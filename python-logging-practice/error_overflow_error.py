import logging

logging.basicConfig(
    level=logging.ERROR,
    format="%(levelname)s: %(message)s"
)

logger = logging.getLogger(__name__)

try:
    result = 10.0 ** 10000

except OverflowError:
    logger.error("Numeric value overflowed", exc_info=True)
