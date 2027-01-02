import logging

logging.basicConfig(
    level=logging.ERROR,
    format="%(levelname)s: %(message)s"
)

logger = logging.getLogger(__name__)

try:
    result = 10 / 0
except ZeroDivisionError:
    logger.error("Division failed")
