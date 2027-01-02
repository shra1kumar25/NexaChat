import logging

logging.basicConfig(
    level=logging.ERROR,
    format="%(levelname)s: %(message)s"
)

logger = logging.getLogger(__name__)

try:
    result = "100" + 50
except TypeError:
    logger.error("Type conversion failed", exc_info=True)
