import logging

logging.basicConfig(
    level=logging.ERROR,
    format="%(levelname)s: %(message)s"
)

logger = logging.getLogger(__name__)

try:
    name = "Python"
    name.append(" Programming")

except AttributeError:
    logger.error("Invalid attribute access", exc_info=True)
