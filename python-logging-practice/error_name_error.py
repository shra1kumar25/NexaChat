import logging

logging.basicConfig(
    level=logging.ERROR,
    format="%(levelname)s: %(message)s"
)

logger = logging.getLogger(__name__)

try:
    print(employee_name)

except NameError:
    logger.error("Variable is not defined", exc_info=True)
