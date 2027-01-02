import logging

logging.basicConfig(
    level=logging.ERROR,
    format="%(levelname)s: %(message)s"
)

logger = logging.getLogger(__name__)

try:
    from math import invalid_function

except ImportError:
    logger.error("Module import failed", exc_info=True)
