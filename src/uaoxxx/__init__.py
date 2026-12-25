"""uaoxxx — a digital living system: immutable kernel, mutating shell,
learning / evolution / mutation as the seventh dimension. No specific user:
every actor passes the same contract."""
from .kernel import Kernel
from .kernel_lock import KERNEL_ABI
__version__ = "0.1.0"  # pre-release; v1.0.0 awaits external audit (see OWNER_QUESTIONS)
__all__ = ["Kernel", "KERNEL_ABI", "__version__"]
