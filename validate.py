#!/usr/bin/env python3
import sys
import os
import argparse
import re


IMAGE_TAG_PATTERN = re.compile(r'^([^/]+/)?([^:@]+)(:([^/]+))?(@sha256:.+)?$')


def parse_simple_yaml(content):
    documents = []
    document_fragments = re.split(r'^---\s*$', content, flags=re.MULTILINE)
    
    for fragment in document_fragments:
        fragment = fragment.strip()
        if not fragment:
            continue
        
        lines = fragment.split('\n')
        i = 0
        
        def get_indent_level(line):
            stripped = line.lstrip()
            return len(line) - len(stripped), stripped
        
        def parse_node(current_indent):
            nonlocal i
            result = {}
            is_list = False
            
            while i < len(lines):
                if i >= len(lines):
                    break
                
                line = lines[i]
                indent, stripped = get_indent_level(line)
                
                if not stripped or stripped.startswith('#'):
                    i += 1
                    continue
                
                if stripped.startswith('...'):
                    break
                
                if indent <= current_indent and result:
                    break
                
                if stripped.startswith('- '):
                    if not result:
                        result = []
                        is_list = True
                    if is_list:
                        item_content = stripped[2:].strip()
                        if ':' in item_content:
                            key_part, value_part = item_content.split(':', 1)
                            key = key_part.strip()
                            value = value_part.strip()
                            item = {key: parse_scalar(value)} if value else {key: {}}
                            i += 1
                            saved_i = i
                            sub_node = parse_node(indent)
                            if isinstance(sub_node, dict) and sub_node:
                                item.update(sub_node)
                            elif isinstance(sub_node, list) and sub_node:
                                item[key] = sub_node
                            if list(item.keys()) == [key] and item[key] == {}:
                                item = {}
                                i = saved_i
                                sub_node = parse_node(indent + 2)
                                if isinstance(sub_node, dict):
                                    item = sub_node
                            result.append(item)
                        else:
                            result.append(parse_scalar(item_content))
                            i += 1
                    else:
                        break
                elif ':' in stripped:
                    if is_list:
                        break
                    key_part, value_part = stripped.split(':', 1)
                    key = key_part.strip()
                    value = value_part.strip()
                    
                    if value:
                        result[key] = parse_scalar(value)
                        i += 1
                    else:
                        i += 1
                        sub_result = parse_node(indent)
                        result[key] = sub_result
                else:
                    i += 1
            
            return result
        
        def parse_scalar(value):
            value = value.strip()
            if value.lower() == 'true':
                return True
            if value.lower() == 'false':
                return False
            if value.lower() == 'null' or value == '~' or value == '':
                return None
            if (value.startswith('"') and value.endswith('"')) or \
               (value.startswith("'") and value.endswith("'")):
                return value[1:-1]
            try:
                return int(value)
            except ValueError:
                pass
            try:
                return float(value)
            except ValueError:
                pass
            return value
        
        doc = parse_node(-1)
        if doc:
            documents.append(doc)
    
    return documents


def deep_get(d, keys, default=None):
    if isinstance(keys, str):
        keys = keys.split('.')
    for k in keys:
        if isinstance(d, dict) and k in d:
            d = d[k]
        elif isinstance(d, list) and k.startswith('[') and k.endswith(']'):
            try:
                idx = int(k[1:-1])
                d = d[idx]
            except:
                return default
        else:
            return default
    return d


def debug_print(obj, indent=0):
    prefix = "  " * indent
    if isinstance(obj, dict):
        for k, v in obj.items():
            print(f"{prefix}{k}:")
            debug_print(v, indent + 1)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            print(f"{prefix}[{i}]:")
            debug_print(item, indent + 1)
    else:
        print(f"{prefix}{obj} ({type(obj).__name__})")


def flatten_container(container):
    if not isinstance(container, dict):
        return container
    
    result = {}
    for k, v in container.items():
        if isinstance(v, dict):
            if len(container) == 1:
                result[k] = v
                result.update(v)
            else:
                result[k] = v
        else:
            result[k] = v
    return result


class K8sValidator:
    def __init__(self):
        self.violations = []
        self.ignored_rules = set()
        
        self.NAMESPACELESS_KINDS = {
            'Namespace', 'ClusterRole', 'ClusterRoleBinding',
            'PersistentVolume', 'StorageClass', 'PriorityClass',
            'MutatingWebhookConfiguration', 'ValidatingWebhookConfiguration',
            'CustomResourceDefinition', 'APIService'
        }
        
        self.WORKLOAD_KINDS = {
            'Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet', 'Pod'
        }
        
        self.RULES = {
            'required-fields': ('ERROR', self.check_required_fields),
            'resource-limits': ('ERROR', self.check_resource_limits),
            'image-tag': ('WARN', self.check_image_tag),
            'security-context': ('ERROR', self.check_security_context),
            'probes': ('WARN', self.check_probes),
            'replicas': ('WARN', self.check_replicas)
        }
    
    def load_ignore_rules(self, ignore_file):
        if os.path.exists(ignore_file):
            with open(ignore_file, 'r') as f:
                for line in f:
                    rule = line.strip()
                    if rule and not rule.startswith('#'):
                        self.ignored_rules.add(rule)
        else:
            print('Warning: ignore file not found, proceeding without ignores')
    
    def add_violation(self, file_path, resource_path, rule_name, severity, message):
        if rule_name in self.ignored_rules:
            return
        self.violations.append({
            'file': file_path,
            'path': resource_path,
            'rule': rule_name,
            'severity': severity,
            'message': message
        })
    
    def check_required_fields(self, file_path, doc):
        if 'apiVersion' not in doc:
            self.add_violation(file_path, 'apiVersion', 'required-fields', 'ERROR', '缺少必填字段 apiVersion')
        
        if 'kind' not in doc:
            self.add_violation(file_path, 'kind', 'required-fields', 'ERROR', '缺少必填字段 kind')
        
        if 'metadata' not in doc:
            self.add_violation(file_path, 'metadata', 'required-fields', 'ERROR', '缺少必填字段 metadata')
        else:
            metadata = doc['metadata']
            if isinstance(metadata, dict):
                if 'name' not in metadata:
                    self.add_violation(file_path, 'metadata.name', 'required-fields', 'ERROR', '缺少必填字段 metadata.name')
                
                kind = doc.get('kind', '')
                if kind not in self.NAMESPACELESS_KINDS:
                    if 'namespace' not in metadata:
                        self.add_violation(file_path, 'metadata.namespace', 'required-fields', 'ERROR', '缺少必填字段 metadata.namespace')
    
    def _get_containers(self, doc):
        kind = doc.get('kind', '')
        if kind == 'Pod':
            spec = doc.get('spec', {})
        else:
            spec = deep_get(doc, 'spec.template.spec', {})
        
        containers = []
        if isinstance(spec, dict):
            containers = spec.get('containers', [])
        
        if not isinstance(containers, list):
            containers = []
        
        normalized = []
        for c in containers:
            if isinstance(c, dict):
                normalized.append(flatten_container(c))
            else:
                normalized.append(c)
        return normalized
    
    def check_resource_limits(self, file_path, doc):
        kind = doc.get('kind', '')
        if kind not in self.WORKLOAD_KINDS:
            return
        
        containers = self._get_containers(doc)
        for idx, container in enumerate(containers):
            container_path = self._get_container_path(kind, idx)
            if not isinstance(container, dict):
                continue
            
            resources = container.get('resources', {})
            if not isinstance(resources, dict):
                self.add_violation(file_path, f'{container_path}.resources', 'resource-limits', 'ERROR', '容器未配置 resources')
                continue
            
            limits = resources.get('limits', {})
            if not isinstance(limits, dict):
                self.add_violation(file_path, f'{container_path}.resources.limits', 'resource-limits', 'ERROR', '容器未配置 resources.limits')
                continue
            
            if 'memory' not in limits:
                self.add_violation(file_path, f'{container_path}.resources.limits.memory', 'resource-limits', 'ERROR', '容器未配置 resources.limits.memory')
            
            if 'cpu' not in limits:
                self.add_violation(file_path, f'{container_path}.resources.limits.cpu', 'resource-limits', 'ERROR', '容器未配置 resources.limits.cpu')
    
    def check_image_tag(self, file_path, doc):
        kind = doc.get('kind', '')
        if kind not in self.WORKLOAD_KINDS:
            return
        
        containers = self._get_containers(doc)
        for idx, container in enumerate(containers):
            container_path = self._get_container_path(kind, idx)
            if not isinstance(container, dict):
                continue
            
            image = container.get('image', '')
            if not image:
                self.add_violation(file_path, f'{container_path}.image', 'image-tag', 'ERROR', '容器未配置 image')
                continue
            
            match = IMAGE_TAG_PATTERN.match(image)
            if match:
                tag = match.group(4)
                if not tag:
                    self.add_violation(file_path, f'{container_path}.image', 'image-tag', 'WARN', f'镜像 {image} 未指定标签，建议使用固定版本')
                elif tag == 'latest':
                    self.add_violation(file_path, f'{container_path}.image', 'image-tag', 'WARN', f'镜像 {image} 使用了 :latest 标签，建议使用固定版本')
    
    def check_security_context(self, file_path, doc):
        kind = doc.get('kind', '')
        if kind not in self.WORKLOAD_KINDS:
            return
        
        containers = self._get_containers(doc)
        for idx, container in enumerate(containers):
            container_path = self._get_container_path(kind, idx)
            if not isinstance(container, dict):
                continue
            
            security_context = container.get('securityContext', {})
            if not isinstance(security_context, dict):
                self.add_violation(file_path, f'{container_path}.securityContext', 'security-context', 'ERROR', '容器未正确配置 securityContext')
                continue
            
            run_as_non_root = security_context.get('runAsNonRoot')
            if run_as_non_root is None or run_as_non_root is False:
                self.add_violation(file_path, f'{container_path}.securityContext.runAsNonRoot', 'security-context', 'ERROR', '容器以 root 用户运行（runAsNonRoot 未设置或为 false），建议设置 runAsNonRoot: true')
    
    def check_probes(self, file_path, doc):
        kind = doc.get('kind', '')
        if kind not in self.WORKLOAD_KINDS:
            return
        
        if kind == 'Pod':
            metadata = doc.get('metadata', {})
            if isinstance(metadata, dict):
                labels = metadata.get('labels', {})
                if isinstance(labels, dict):
                    if labels.get('job-name'):
                        return
        
        containers = self._get_containers(doc)
        for idx, container in enumerate(containers):
            container_path = self._get_container_path(kind, idx)
            if not isinstance(container, dict):
                continue
            
            if 'livenessProbe' not in container:
                self.add_violation(file_path, f'{container_path}.livenessProbe', 'probes', 'WARN', '生产工作负载建议配置 livenessProbe')
            
            if 'readinessProbe' not in container:
                self.add_violation(file_path, f'{container_path}.readinessProbe', 'probes', 'WARN', '生产工作负载建议配置 readinessProbe')
    
    def check_replicas(self, file_path, doc):
        kind = doc.get('kind', '')
        if kind != 'Deployment':
            return
        
        spec = doc.get('spec', {}) if isinstance(doc.get('spec'), dict) else {}
        replicas = spec.get('replicas', 1)
        
        if replicas == 1:
            self.add_violation(file_path, 'spec.replicas', 'replicas', 'WARN', f'Deployment 副本数为 {replicas}，建议 >=2 以保证高可用')
    
    def _get_container_path(self, kind, idx):
        if kind == 'Pod':
            return f'spec.containers[{idx}]'
        return f'spec.template.spec.containers[{idx}]'
    
    def validate_file(self, file_path):
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
        except Exception as e:
            self.add_violation(file_path, '', 'file-error', 'ERROR', f'无法读取文件: {str(e)}')
            return
        
        try:
            documents = parse_simple_yaml(content)
        except Exception as e:
            self.add_violation(file_path, '', 'parse-error', 'ERROR', f'YAML 解析错误: {str(e)}')
            return
        
        for doc in documents:
            if not doc:
                continue
            
            for rule_name, (severity, check_func) in self.RULES.items():
                if rule_name not in self.ignored_rules:
                    check_func(file_path, doc)
    
    def print_violations(self):
        if not self.violations:
            print("✅ 未发现违规问题")
            return 0
        
        error_count = 0
        warn_count = 0
        
        current_file = None
        for v in self.violations:
            if v['file'] != current_file:
                current_file = v['file']
                print(f"\n📄 {current_file}")
            
            prefix = '❌ ERROR' if v['severity'] == 'ERROR' else '⚠️ WARN'
            if v['severity'] == 'ERROR':
                error_count += 1
            else:
                warn_count += 1
            
            print(f"  {prefix} [{v['rule']}] {v['path']}: {v['message']}")
        
        print(f"\n📊 总计: {error_count} 个错误, {warn_count} 个警告")
        return 1 if error_count > 0 else 0


def main():
    parser = argparse.ArgumentParser(description='Kubernetes YAML 静态校验工具')
    parser.add_argument('files', nargs='+', help='要校验的 YAML 文件（支持通配符）')
    parser.add_argument('--ignore', help='忽略指定规则的文件路径')
    parser.add_argument('--debug', action='store_true', help='调试模式，打印解析结果')
    
    args = parser.parse_args()
    
    if args.debug:
        for file_path in args.files:
            if os.path.exists(file_path):
                with open(file_path, 'r') as f:
                    content = f.read()
                docs = parse_simple_yaml(content)
                print(f"\n=== {file_path} ===")
                for i, doc in enumerate(docs):
                    print(f"\n--- Document {i} ---")
                    debug_print(doc)
        return 0
    
    validator = K8sValidator()
    
    if args.ignore:
        validator.load_ignore_rules(args.ignore)
    
    file_patterns = args.files
    all_files = []
    
    for pattern in file_patterns:
        if '*' in pattern or '?' in pattern:
            import glob
            matched_files = glob.glob(pattern)
            all_files.extend(matched_files)
        else:
            if os.path.exists(pattern):
                all_files.append(pattern)
    
    if not all_files:
        print("未找到匹配的文件")
        return 1
    
    for file_path in all_files:
        validator.validate_file(file_path)
    
    return validator.print_violations()


if __name__ == '__main__':
    sys.exit(main())
