"""执行环境抽象层。

提供统一的执行环境接口，支持 Local / Docker / SSH 三种后端，
所有工具操作均基于当前环境实例，不直接调用 subprocess。
"""

from digital_employee.environment.base import BaseEnvironment
from digital_employee.environment.local import LocalEnvironment
from digital_employee.environment.docker import DockerEnvironment
from digital_employee.environment.ssh import SSHEnvironment

__all__ = ["BaseEnvironment", "LocalEnvironment", "DockerEnvironment", "SSHEnvironment"]
