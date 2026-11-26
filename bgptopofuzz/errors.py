class ExperimentError(ValueError):
    """An input experiment is invalid or cannot be compiled faithfully."""

    code = "INVALID_EXPERIMENT"


class UnsupportedExperiment(ExperimentError):
    code = "UNSUPPORTED"
