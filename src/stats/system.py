"""System statistics and monitoring (read-only)."""

from typing import Dict, Any, List, Optional
from datetime import datetime
import re

from ..palo_alto_client.client import PaloAltoClient
from ..utils.logger import get_logger, update_logger_firewall_context
from ..utils.parsers import parse_data_types
from ..utils.stats_config import StatsCollectionConfig
from config.settings import settings

logger = get_logger(__name__)

# Cardinality bounds for per-process series derived from `top`.
# Overridden by stats_collection.top_processes, top_processes_hard_cap,
# and min_cpu_percent when those settings are present.
DEFAULT_TOP_PROCESSES = 25
DEFAULT_TOP_PROCESSES_HARD_CAP = 40
DEFAULT_MIN_CPU_PERCENT = 1.0

# Sentinel series. `_kernel` collapses unbounded kernel-thread names.
# `_other` is everything that did not make the cardinality cap.
KERNEL_PROCESS_NAME = '_kernel'
OTHER_PROCESS_NAME = '_other'

# Kernel workers whose names include a CPU or instance id. A stable comm
# such as `kswapd0` is left alone unless top prints it in brackets.
_KERNEL_COMM_PREFIXES = frozenset({'kworker', 'migration', 'ksoftirqd', 'cpuhp'})

_PROCESS_HEADER_RE = re.compile(
    r'^\s*PID\s+USER\s+PR\s+NI\s+VIRT\s+RES\s+SHR\s+S\s+%CPU\s+%MEM\s+TIME\+\s+COMMAND\s*$'
)
_SIZE_RE = re.compile(r'^([0-9]*\.?[0-9]+)([kmgtp])?$', re.IGNORECASE)
_PROCESS_STATE_RE = re.compile(r'^[A-Z]$')
_PERCENT_RE = re.compile(r'^\d+(?:\.\d+)?$')
_CPU_TIME_DAYS_RE = re.compile(r'^(\d+)\+(\d+):(\d+):(\d+(?:\.\d+)?)$')
_CPU_TIME_HMS_RE = re.compile(r'^(\d+):(\d+):(\d+(?:\.\d+)?)$')
_CPU_TIME_MS_RE = re.compile(r'^(\d+):(\d+(?:\.\d+)?)$')

# top memory suffixes are binary (KiB, MiB, GiB, ...). A bare number is KiB.
_SIZE_TO_MIB = {
    '': 1.0 / 1024.0,
    'k': 1.0 / 1024.0,
    'm': 1.0,
    'g': 1024.0,
    't': 1024.0 * 1024.0,
    'p': 1024.0 * 1024.0 * 1024.0,
}


class SystemStats:
    """System statistics collector (read-only)."""
    
    def __init__(self, client: PaloAltoClient):
        self.client = client
        self.stats_config = StatsCollectionConfig(settings)
        # Update logger with firewall context from client
        if not client.multi_firewall_mode:
            update_logger_firewall_context(logger, client.firewall_name, client.host)
        else:
            # In multi-firewall mode, we'll update the logger context dynamically
            # when processing each firewall in the _get_system_data_single function
            pass
    
    def get_system_data(self) -> Dict[str, Any]:
        """Get comprehensive system data from all firewalls."""
        def _get_system_data_single(client: PaloAltoClient) -> Dict[str, Any]:
            """Get system data from a single firewall."""
            # Update logger context for this specific firewall
            update_logger_firewall_context(logger, client.firewall_name, client.host)
            
            result = {}
            firewall_name = client.firewall_name
            
            # Get system info (if enabled)
            if self.stats_config.is_collection_enabled('system', 'system_info', firewall_name):
                try:
                    system_info = client.execute_operational_command('<show><system><info></info></system></show>')
                    system_data = system_info.get('result', {})
                    
                    # Convert uptime to seconds if available
                    if 'system' in system_data and 'uptime' in system_data['system']:
                        uptime_str = system_data['system']['uptime']
                        uptime_seconds = self._convert_uptime_to_seconds(uptime_str)
                        system_data['system']['_uptime_seconds'] = uptime_seconds
                    
                    result['system_info'] = system_data
                except Exception as e:
                    logger.warning(f"Failed to get system info: {e}")
                    result['system_info'] = {}
            else:
                logger.debug(f"System info collection disabled for firewall {firewall_name}")
            
            # Get resource usage (if enabled)
            if self.stats_config.is_collection_enabled('system', 'resource_usage', firewall_name):
                try:
                    resource_usage = client.execute_operational_command('<show><system><resources></resources></system></show>')
                    result['resource_usage'] = self.parse_top_output(resource_usage.get('result', {}))
                except Exception as e:
                    logger.warning(f"Failed to get resource usage: {e}")
                    result['resource_usage'] = {}
            else:
                logger.debug(f"Resource usage collection disabled for firewall {firewall_name}")
            
            # Get disk usage (if enabled)
            if self.stats_config.is_collection_enabled('system', 'disk_usage', firewall_name):
                try:
                    disk_usage = client.execute_operational_command('<show><system><disk-space></disk-space></system></show>')
                    result['disk_usage'] = self.parse_disk_space_string(disk_usage.get('result', {}))
                except Exception as e:
                    logger.warning(f"Failed to get disk usage: {e}")
                    result['disk_usage'] = {}
            else:
                logger.debug(f"Disk usage collection disabled for firewall {firewall_name}")
            
            # Get HA status (if enabled)
            if self.stats_config.is_collection_enabled('system', 'ha_status', firewall_name):
                try:
                    ha_status = client.execute_operational_command('<show><high-availability><state></state></high-availability></show>')
                    result['ha_status'] = ha_status.get('result', {})
                except Exception as e:
                    logger.warning(f"Failed to get HA status: {e}")
                    result['ha_status'] = {}
            else:
                logger.debug(f"HA status collection disabled for firewall {firewall_name}")
            
            # Get environmental data (if enabled)
            if self.stats_config.is_collection_enabled('system', 'environmental', firewall_name):
                try:
                    environmental_data = client.execute_operational_command('<show><system><environmentals></environmentals></system></show>')
                    result['environmental'] = environmental_data.get('result') or {}
                except Exception as e:
                    logger.warning(f"Failed to get environmental data: {e}")
                    result['environmental'] = {}
            else:
                logger.debug(f"Environmental data collection disabled for firewall {firewall_name}")
            
            # Get hardware info (if enabled)
            if self.stats_config.is_collection_enabled('system', 'hardware_info', firewall_name):
                try:
                    hardware_info = client.execute_operational_command('<show><system><hardware></hardware></system></show>')
                    result['hardware_info'] = hardware_info.get('result', {})
                except Exception as e:
                    logger.warning(f"Failed to get hardware info: {e}")
                    result['hardware_info'] = {}
            else:
                logger.debug(f"Hardware info collection disabled for firewall {firewall_name}")
            
            # Get extended CPU data (if enabled)
            if self.stats_config.is_collection_enabled('system', 'extended_cpu', firewall_name):
                try:
                    extended_cpu_data = client.execute_operational_command('<show><running><resource-monitor></resource-monitor></running></show>')
                    result['extended_cpu'] = extended_cpu_data.get('result', {})
                except Exception as e:
                    logger.warning(f"Failed to get extended CPU data: {e}")
                    result['extended_cpu'] = {}
            else:
                logger.debug(f"Extended CPU data collection disabled for firewall {firewall_name}")
            
            # Get master key properties (if enabled)
            if self.stats_config.is_collection_enabled('system', 'masterkey', firewall_name):
                try:
                    masterkey_data = client.execute_operational_command('<show><system><masterkey-properties></masterkey-properties></system></show>')
                    result['masterkey'] = masterkey_data.get('result') or {}
                except Exception as e:
                    logger.warning(f"Failed to get master key properties: {e}")
                    result['masterkey'] = {}
            else:
                logger.debug(f"Master key collection disabled for firewall {firewall_name}")
            
            # Add timestamp
            result['timestamp'] = datetime.now().isoformat()
            
            return parse_data_types(result)
        
        # Execute on all firewalls using the unified client
        return self.client.execute_on_all_firewalls(_get_system_data_single)
    

    def parse_top_output(
        self,
        top_output: str,
        top_processes: Optional[int] = None,
        top_processes_hard_cap: Optional[int] = None,
        min_cpu_percent: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Parse top command output and extract key metrics.

        Summary fields (load, CPU, memory, tasks) are unchanged. When a process
        table is present it is aggregated by command name and stored on
        ``processes``. PID, user, and priority are dropped.

        Args:
            top_output: Raw ``show system resources`` text, or a dict wrapping it.
            top_processes: How many commands to keep, ranked by resident memory.
                Defaults to ``stats_collection.top_processes`` or 25.
            top_processes_hard_cap: Extra room for hot, zombie, or D-state
                commands beyond the RSS ranking. Defaults to
                ``stats_collection.top_processes_hard_cap`` or 40.
            min_cpu_percent: Summed ``%CPU`` at or above this keeps a command
                even when it is outside the RSS ranking. Defaults to
                ``stats_collection.min_cpu_percent`` or 1.0.

        Returns:
            Parsed summary metrics. Includes ``processes`` when a process
            table header was found.
        """
        if not top_output:
            return {}
        
        # Handle case where top_output is a dictionary instead of string
        if isinstance(top_output, dict):
            # If it's a dictionary, try to extract the text content
            if 'text' in top_output:
                top_output = top_output['text']
            elif 'result' in top_output:
                top_output = str(top_output['result'])
            else:
                return {}
        
        # Ensure we have a string to work with
        if not isinstance(top_output, str):
            return {}
        
        lines = top_output.strip().split('\n')
        if len(lines) < 5:
            return {}
        
        metrics = {}
        
        # Parse first line: uptime and load average
        # Example: "top - 12:26:55 up 6 days,  1:15,  0 users,  load average: 0.81, 0.91, 0.79"
        first_line = lines[0]
        uptime_match = re.search(r'up\s+(\d+)\s+days?,\s*(\d+):(\d+)', first_line)
        if uptime_match:
            metrics['uptime_days'] = int(uptime_match.group(1))
            metrics['uptime_hours'] = int(uptime_match.group(2))
            metrics['uptime_minutes'] = int(uptime_match.group(3))
        
        load_match = re.search(r'load average:\s*([\d.]+),\s*([\d.]+),\s*([\d.]+)', first_line)
        if load_match:
            metrics['load_average_1min'] = float(load_match.group(1))
            metrics['load_average_5min'] = float(load_match.group(2))
            metrics['load_average_15min'] = float(load_match.group(3))
        
        # Parse second line: task summary
        # Example: "Tasks: 247 total,   2 running, 244 sleeping,   0 stopped,   1 zombie"
        if len(lines) > 1:
            tasks_line = lines[1]
            tasks_match = re.search(r'Tasks:\s*(\d+)\s+total,\s*(\d+)\s+running,\s*(\d+)\s+sleeping,\s*(\d+)\s+stopped,\s*(\d+)\s+zombie', tasks_line)
            if tasks_match:
                metrics['tasks_total'] = int(tasks_match.group(1))
                metrics['tasks_running'] = int(tasks_match.group(2))
                metrics['tasks_sleeping'] = int(tasks_match.group(3))
                metrics['tasks_stopped'] = int(tasks_match.group(4))
                metrics['tasks_zombie'] = int(tasks_match.group(5))
        
        # Parse third line: CPU usage
        # Example: "%Cpu(s):  9.0 us, 16.4 sy,  9.0 ni, 62.7 id,  0.0 wa,  1.5 hi,  1.5 si,  0.0 st"
        if len(lines) > 2:
            cpu_line = lines[2]
            cpu_match = re.search(r'%Cpu\(s\):\s*([\d.]+)\s+us,\s*([\d.]+)\s+sy,\s*([\d.]+)\s+ni,\s*([\d.]+)\s+id,\s*([\d.]+)\s+wa,\s*([\d.]+)\s+hi,\s*([\d.]+)\s+si,\s*([\d.]+)\s+st', cpu_line)
            if cpu_match:
                metrics['cpu_user'] = float(cpu_match.group(1))
                metrics['cpu_system'] = float(cpu_match.group(2))
                metrics['cpu_nice'] = float(cpu_match.group(3))
                metrics['cpu_idle'] = float(cpu_match.group(4))
                metrics['cpu_iowait'] = float(cpu_match.group(5))
                metrics['cpu_hardware_interrupt'] = float(cpu_match.group(6))
                metrics['cpu_software_interrupt'] = float(cpu_match.group(7))
                metrics['cpu_steal'] = float(cpu_match.group(8))
        
        # Parse fourth line: memory usage
        # Example: "MiB Mem :  16030.8 total,    919.4 free,   5004.1 used,  10107.3 buff/cache"
        if len(lines) > 3:
            mem_line = lines[3]
            mem_match = re.search(r'MiB Mem\s*:\s*([\d.]+)\s+total,\s*([\d.]+)\s+free,\s*([\d.]+)\s+used,\s*([\d.]+)\s+buff/cache', mem_line)
            if mem_match:
                metrics['memory_total_mib'] = float(mem_match.group(1))
                metrics['memory_free_mib'] = float(mem_match.group(2))
                metrics['memory_used_mib'] = float(mem_match.group(3))
                metrics['memory_buff_cache_mib'] = float(mem_match.group(4))
                
                # Calculate memory usage percentage
                total = metrics['memory_total_mib']
                used = metrics['memory_used_mib']
                if total > 0:
                    metrics['memory_usage_percent'] = (used / total) * 100
        
        # Parse fifth line: swap usage
        # Example: "MiB Swap:   4000.0 total,   3999.7 free,      0.2 used.   5575.6 avail Mem"
        if len(lines) > 4:
            swap_line = lines[4]
            swap_match = re.search(r'MiB Swap:\s*([\d.]+)\s+total,\s*([\d.]+)\s+free,\s*([\d.]+)\s+used\.\s*([\d.]+)\s+avail Mem', swap_line)
            if swap_match:
                metrics['swap_total_mib'] = float(swap_match.group(1))
                metrics['swap_free_mib'] = float(swap_match.group(2))
                metrics['swap_used_mib'] = float(swap_match.group(3))
                metrics['memory_available_mib'] = float(swap_match.group(4))
                
                # Calculate swap usage percentage
                swap_total = metrics['swap_total_mib']
                swap_used = metrics['swap_used_mib']
                if swap_total > 0:
                    metrics['swap_usage_percent'] = (swap_used / swap_total) * 100
                else:
                    # No swap configured or available
                    metrics['swap_usage_percent'] = 0.0
        
        processes = self._parse_process_table(
            lines,
            top_processes=top_processes,
            top_processes_hard_cap=top_processes_hard_cap,
            min_cpu_percent=min_cpu_percent,
        )
        if processes is not None:
            metrics['processes'] = processes
        
        return metrics

    def _process_series_limits(
        self,
        top_processes: Optional[int],
        top_processes_hard_cap: Optional[int],
        min_cpu_percent: Optional[float],
    ) -> tuple:
        """Resolve per-process cardinality limits from arguments or settings."""
        if top_processes is None:
            top_processes = settings.get('stats_collection.top_processes', DEFAULT_TOP_PROCESSES)
        if top_processes_hard_cap is None:
            top_processes_hard_cap = settings.get(
                'stats_collection.top_processes_hard_cap',
                DEFAULT_TOP_PROCESSES_HARD_CAP,
            )
        if min_cpu_percent is None:
            min_cpu_percent = settings.get(
                'stats_collection.min_cpu_percent',
                DEFAULT_MIN_CPU_PERCENT,
            )

        try:
            top_processes = int(top_processes)
        except (TypeError, ValueError):
            top_processes = DEFAULT_TOP_PROCESSES
        try:
            top_processes_hard_cap = int(top_processes_hard_cap)
        except (TypeError, ValueError):
            top_processes_hard_cap = DEFAULT_TOP_PROCESSES_HARD_CAP
        try:
            min_cpu_percent = float(min_cpu_percent)
        except (TypeError, ValueError):
            min_cpu_percent = DEFAULT_MIN_CPU_PERCENT

        if top_processes < 1:
            top_processes = DEFAULT_TOP_PROCESSES
        if top_processes_hard_cap < top_processes:
            top_processes_hard_cap = top_processes
        return top_processes, top_processes_hard_cap, min_cpu_percent

    def _parse_size_mib(self, value: str) -> float:
        """Parse a top memory column into MiB.

        Bare numbers and the ``k`` suffix are KiB. ``m``, ``g``, ``t``, and
        ``p`` are binary multiples of that.
        """
        text = value.strip().rstrip('+')
        match = _SIZE_RE.match(text)
        if not match:
            return 0.0
        number = float(match.group(1))
        suffix = (match.group(2) or '').lower()
        return number * _SIZE_TO_MIB.get(suffix, 0.0)

    def _parse_cpu_time_seconds(self, value: str) -> float:
        """Parse top ``TIME+`` into seconds.

        Accepted forms:
        - ``mm:ss.ss`` and ``mmm:ss`` — the first field is minutes
        - ``h:mm:ss`` — hours, minutes, seconds (one or more hour digits)
        - ``d+h:mm:ss`` — days plus a clock time
        """
        text = value.strip()
        days_match = _CPU_TIME_DAYS_RE.match(text)
        if days_match:
            days = int(days_match.group(1))
            hours = int(days_match.group(2))
            minutes = int(days_match.group(3))
            seconds = float(days_match.group(4))
            return days * 86400 + hours * 3600 + minutes * 60 + seconds

        clock_match = _CPU_TIME_HMS_RE.match(text)
        if clock_match:
            hours = int(clock_match.group(1))
            minutes = int(clock_match.group(2))
            seconds = float(clock_match.group(3))
            return hours * 3600 + minutes * 60 + seconds

        minutes_match = _CPU_TIME_MS_RE.match(text)
        if minutes_match:
            minutes = int(minutes_match.group(1))
            seconds = float(minutes_match.group(2))
            return minutes * 60 + seconds

        return 0.0

    def _normalize_command(self, command: str) -> str:
        """Collapse a top COMMAND value to a stable series name.

        Kernel threads (bracketed names, and workers whose names embed an
        instance id) share one series. Anything else keeps the executable
        name, without arguments.
        """
        name = command.strip()
        if not name or name.startswith('['):
            return KERNEL_PROCESS_NAME if name.startswith('[') else ''

        token = name.split()[0]
        if token.startswith('[') or (token.endswith(']') and '[' in token):
            return KERNEL_PROCESS_NAME

        head = token.split('/', 1)[0]
        if head in _KERNEL_COMM_PREFIXES:
            return KERNEL_PROCESS_NAME

        if '/' in token:
            token = token.rsplit('/', 1)[-1]
        return token

    def _empty_process_bucket(self, name: str) -> Dict[str, Any]:
        """Return a zeroed aggregate for one command name."""
        return {
            'process': name,
            'rss_mib': 0.0,
            'mem_percent': 0.0,
            'cpu_percent': 0.0,
            'cpu_time_seconds': 0.0,
            'virt_mib': 0.0,
            'process_count': 0,
            'running_count': 0,
            'zombie_count': 0,
            'uninterruptible_count': 0,
        }

    def _add_process_sample(self, bucket: Dict[str, Any], sample: Dict[str, Any]) -> None:
        """Add one process row, or one aggregate, into a bucket."""
        bucket['rss_mib'] += sample['rss_mib']
        bucket['mem_percent'] += sample['mem_percent']
        bucket['cpu_percent'] += sample['cpu_percent']
        bucket['cpu_time_seconds'] += sample['cpu_time_seconds']
        bucket['virt_mib'] += sample['virt_mib']
        bucket['process_count'] += sample.get('process_count', 1)
        bucket['running_count'] += sample.get('running_count', 1 if sample.get('state') == 'R' else 0)
        bucket['zombie_count'] += sample.get('zombie_count', 1 if sample.get('state') == 'Z' else 0)
        bucket['uninterruptible_count'] += sample.get(
            'uninterruptible_count',
            1 if sample.get('state') == 'D' else 0,
        )

    def _round_process_bucket(self, bucket: Dict[str, Any]) -> Dict[str, Any]:
        """Round gauge fields for stable output. Counts stay integers."""
        for key in ('rss_mib', 'mem_percent', 'cpu_percent', 'cpu_time_seconds', 'virt_mib'):
            bucket[key] = round(float(bucket[key]), 2)
        return bucket

    def _parse_process_row(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse one top process row. Returns None when the line is not a row.

        The PAN-OS API copy of top leaves USER empty for uid 0, so root rows
        have one fewer whitespace-separated field. The state column (a single
        capital letter followed by %CPU and %MEM) anchors the rest.
        """
        parts = line.split()
        if not parts or not parts[0].isdigit():
            return None

        state_index = None
        for candidate in (7, 6):
            if (
                len(parts) > candidate + 4
                and _PROCESS_STATE_RE.match(parts[candidate])
                and _PERCENT_RE.match(parts[candidate + 1])
                and _PERCENT_RE.match(parts[candidate + 2])
            ):
                state_index = candidate
                break
        if state_index is None:
            return None

        command = self._normalize_command(' '.join(parts[state_index + 4:]))
        if not command:
            return None

        return {
            'process': command,
            'state': parts[state_index],
            'rss_mib': self._parse_size_mib(parts[state_index - 2]),
            'virt_mib': self._parse_size_mib(parts[state_index - 3]),
            'cpu_percent': float(parts[state_index + 1]),
            'mem_percent': float(parts[state_index + 2]),
            'cpu_time_seconds': self._parse_cpu_time_seconds(parts[state_index + 3]),
        }

    def _aggregate_processes(
        self,
        rows: List[Dict[str, Any]],
        top_processes: int,
        hard_cap: int,
        min_cpu_percent: float,
    ) -> List[Dict[str, Any]]:
        """Sum rows by command, then apply the RSS ranking and hard cap.

        The top ``top_processes`` commands by resident memory are kept. Commands
        outside that ranking are also kept when they are hot, zombie, or in
        uninterruptible sleep, until ``hard_cap`` series. The rest roll into
        ``_other`` so the kept rows still account for the whole table.
        """
        grouped: Dict[str, Dict[str, Any]] = {}
        for row in rows:
            bucket = grouped.get(row['process'])
            if bucket is None:
                bucket = self._empty_process_bucket(row['process'])
                grouped[row['process']] = bucket
            self._add_process_sample(bucket, row)

        ranked = sorted(grouped.values(), key=lambda item: (-item['rss_mib'], item['process']))
        kept: List[Dict[str, Any]] = []
        kept_names = set()

        for item in ranked:
            if len(kept) >= top_processes:
                break
            kept.append(item)
            kept_names.add(item['process'])

        def keep_matching(predicate) -> None:
            for item in ranked:
                if len(kept) >= hard_cap:
                    return
                if item['process'] in kept_names or not predicate(item):
                    continue
                kept.append(item)
                kept_names.add(item['process'])

        # Stuck processes first, so a 0-RSS zombie is not crowded out by a
        # merely warm command when the hard cap is tight.
        keep_matching(lambda item: item['zombie_count'] > 0 or item['uninterruptible_count'] > 0)
        keep_matching(lambda item: item['cpu_percent'] >= min_cpu_percent)

        others = [item for item in ranked if item['process'] not in kept_names]
        if others:
            rolled = self._empty_process_bucket(OTHER_PROCESS_NAME)
            for item in others:
                self._add_process_sample(rolled, item)
            kept.append(rolled)

        named = [item for item in kept if item['process'] != OTHER_PROCESS_NAME]
        named.sort(key=lambda item: (-item['rss_mib'], item['process']))
        other = [item for item in kept if item['process'] == OTHER_PROCESS_NAME]
        return [self._round_process_bucket(item) for item in named + other]

    def _parse_process_table(
        self,
        lines: List[str],
        top_processes: Optional[int] = None,
        top_processes_hard_cap: Optional[int] = None,
        min_cpu_percent: Optional[float] = None,
    ) -> Optional[List[Dict[str, Any]]]:
        """Parse and cap the process table. None when top printed no table."""
        header_index = None
        for index, line in enumerate(lines):
            if _PROCESS_HEADER_RE.match(line):
                header_index = index
                break
        if header_index is None:
            return None

        rows = []
        for line in lines[header_index + 1:]:
            if not line.strip() or _PROCESS_HEADER_RE.match(line):
                continue
            row = self._parse_process_row(line)
            if row is not None:
                rows.append(row)

        limit, hard_cap, min_cpu = self._process_series_limits(
            top_processes,
            top_processes_hard_cap,
            min_cpu_percent,
        )
        return self._aggregate_processes(rows, limit, hard_cap, min_cpu)

    def parse_disk_usage(self, disk_data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse disk usage data."""
        disk_usage = {}
        
        if 'disk-space' in disk_data and 'entry' in disk_data['disk-space']:
            entries = disk_data['disk-space']['entry']
            if not isinstance(entries, list):
                entries = [entries]
            
            for entry in entries:
                mount_point = entry.get('mount-point', 'unknown')
                disk_usage[mount_point] = {
                    'device': entry.get('device', 'N/A'),
                    'size': entry.get('size', 'N/A'),
                    'used': entry.get('used', 'N/A'),
                    'available': entry.get('available', 'N/A'),
                    'use_percent': entry.get('use-percent', 'N/A')
                }
        
        return disk_usage

    def parse_disk_space_string(self, disk_output: str) -> Dict[str, Any]:
        """Parse disk space output from df command string."""
        disk_usage = {}
        
        # Handle case where disk_output is a dictionary instead of string
        if isinstance(disk_output, dict):
            # If it's a dictionary, try to extract the text content
            if 'text' in disk_output:
                disk_output = disk_output['text']
            elif 'result' in disk_output:
                disk_output = str(disk_output['result'])
            else:
                return {}
        
        # Ensure we have a string to work with
        if not isinstance(disk_output, str):
            return {}
        
        lines = disk_output.strip().split('\n')
        
        # Skip header line
        for line in lines[1:]:
            parts = line.split()
            if len(parts) >= 6:
                filesystem = parts[0]
                size = parts[1]
                used = parts[2]
                available = parts[3]
                use_percent = parts[4].rstrip('%')
                mount_point = parts[5]
                
                disk_usage[mount_point] = {
                    'device': filesystem,
                    'size': size,
                    'used': used,
                    'available': available,
                    'use_percent': use_percent
                }
        
        return disk_usage

    def _convert_uptime_to_seconds(self, uptime_str: str) -> int:
        """
        Convert uptime string to seconds.
        
        Args:
            uptime_str: Uptime string in format "18 days, 22:03:09"
            
        Returns:
            Total uptime in seconds
            
        Example:
            "18 days, 22:03:09" -> 1638189 seconds
        """
        if not uptime_str:
            return 0
            
        try:
            # Parse the uptime string format: "18 days, 22:03:09"
            # Handle variations: "1 day, 22:03:09" or "22:03:09" (no days)
            parts = uptime_str.split(', ')
            
            days = 0
            time_part = uptime_str
            
            if len(parts) == 2:
                # Has days: "18 days, 22:03:09"
                days_match = re.match(r'(\d+)\s+days?', parts[0])
                if days_match:
                    days = int(days_match.group(1))
                    time_part = parts[1]
            elif len(parts) == 1:
                # No days: "22:03:09"
                time_part = parts[0]
            
            # Parse time part: "22:03:09"
            time_match = re.match(r'(\d+):(\d+):(\d+)', time_part)
            if time_match:
                hours = int(time_match.group(1))
                minutes = int(time_match.group(2))
                seconds = int(time_match.group(3))
                
                total_seconds = (days * 24 * 3600) + (hours * 3600) + (minutes * 60) + seconds
                return total_seconds
            else:
                logger.warning(f"Could not parse time part of uptime string: {uptime_str}")
                return 0
                
        except Exception as e:
            logger.warning(f"Error converting uptime string '{uptime_str}' to seconds: {e}")
            return 0