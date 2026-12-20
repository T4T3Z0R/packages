"""Version 3 unsigned validation inputs shared by selection and fingerprints."""

from package_release_contract import TEMPLATE_PACKAGES, workflow_file
from verify_validation_source import SOURCE_METADATA

MODEL_PATH = "scripts/package-pipeline/validation_inputs.py"
MANIFEST_PATH = "arch/packages/manifest.json"
ISOLATION_INPUTS_VERSION = 1

FIXED_SCRIPTS = (
    "verify_source_contract.py",
    "mate_source.py",
    "xfce_source.py",
)
GENERATED_SCRIPTS = (
    "verify_validation_source.py",
    "package_release_contract.py",
    "validate_noctalia_namcap.py",
)


def manifest_inputs(package, config):
    fields = ("status", "auto_publish", "recipe", "source_ref", "release_policy")
    if package not in TEMPLATE_PACKAGES:
        fields += ("upstream",)
    fields += SOURCE_METADATA.get(package, ())
    return {key: config[key] for key in fields if key in config}


def input_paths(package, *, include_isolation=True):
    """Use the recipe tree, workflow file and actual unsigned-job modules."""
    scripts = GENERATED_SCRIPTS if package in TEMPLATE_PACKAGES else FIXED_SCRIPTS
    if include_isolation and package in TEMPLATE_PACKAGES:
        scripts += ("validation_archive.py", "validate_noctalia_candidate.py")
        if package == "gameshell":
            scripts += ("validate_gameshell_candidate.py", "review_arch_image.py")
    return (
        f"arch/{package}/",
        f".github/workflows/{workflow_file(package)}",
        MODEL_PATH,
        *(f"scripts/package-pipeline/{script}" for script in scripts),
    )
