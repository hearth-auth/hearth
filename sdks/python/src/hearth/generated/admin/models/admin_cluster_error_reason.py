from enum import StrEnum


class AdminClusterErrorReason(StrEnum):
    BUILD_MISMATCH = "build_mismatch"
    KEK_MISMATCH = "kek_mismatch"
    NOT_CAUGHT_UP = "not_caught_up"
    WRONG_CLUSTER = "wrong_cluster"
    WRONG_NODE_ID = "wrong_node_id"

    def __str__(self) -> str:
        return str(self.value)
