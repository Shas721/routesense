# ============================================================
# RouteSense Configuration
# ============================================================

# ------------------------------------------------------------
# ML model paths
# ------------------------------------------------------------

from pathlib import Path

ML_MODELS_DIR = Path(__file__).resolve().parent.parent / "ml" / "models"

RF_MODEL_PATH = (
    str(ML_MODELS_DIR / "random_forest_v1.joblib")
)

IF_MODEL_PATH = (
    str(ML_MODELS_DIR / "isolation_forest_v1.joblib")
)


# ------------------------------------------------------------
# Monitoring configuration
# ------------------------------------------------------------

# Flow statistics polling interval in seconds
FLOW_STATS_INTERVAL = 2


# ------------------------------------------------------------
# ML configuration
# ------------------------------------------------------------

# Label used by Random Forest for normal traffic
BENIGN_LABEL = "BENIGN"


# ------------------------------------------------------------
# OpenFlow / Flow Identification configuration
# ------------------------------------------------------------

# Priorities (table-miss is 0, L2/ARP is 1, 5-tuple forwarding is 10, drop is 100)
FLOW_L2_PRIORITY = 1
FLOW_FORWARD_PRIORITY = 10
MITIGATION_DROP_PRIORITY = 100

# Idle timeout (seconds) for learned 5-tuple forwarding flows
FLOW_IDLE_TIMEOUT = 30

# Cookie prefix used to identify RouteSense mitigation drop rules
MITIGATION_COOKIE_BASE = 0x52530000


# ------------------------------------------------------------
# Automatic Mitigation configuration
# ------------------------------------------------------------

# Safe defaults: mitigation engine active in DRY-RUN mode
DEFAULT_MITIGATION_ENABLED = True
DEFAULT_DRY_RUN_MODE = True

# Minimum Random Forest class probability required to treat an attack window as confirmed
RF_CONFIDENCE_THRESHOLD = 0.70

# Consecutive confirmed attack windows required before mitigating a flow
CONSECUTIVE_ATTACK_WINDOWS = 3

# Whether Isolation Forest anomaly flag is strictly required alongside RF attack
# (False = IF acts as supporting corroboration logged in decisions; True = both required)
REQUIRE_ANOMALY_SUPPORT = False

# Default temporary OpenFlow block duration in seconds
BLOCK_DURATION_SECONDS = 30

# Escalate to permanent host-wide isolation on the Nth confirmed attack (more than 2 = 3rd attack)
REPEAT_OFFENDER_THRESHOLD = 3

# Optional Ryu WSGI control server host/port (used when FastAPI notifies Ryu directly)
RYU_CONTROL_HOST = "127.0.0.1"
RYU_CONTROL_PORT = 8080
