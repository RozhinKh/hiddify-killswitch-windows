@{
    Severity = @('Error', 'Warning')

    ExcludeRules = @(
        # Console output is the interface of this CLI tool.
        'PSAvoidUsingWriteHost'

        # Best-effort probes and cleanup deliberately ignore errors.
        'PSAvoidUsingEmptyCatchBlock'

        # Script-level parameters are consumed inside functions.
        'PSReviewUnusedParameter'

        # Internal helpers, not advanced functions with -WhatIf support.
        'PSUseShouldProcessForStateChangingFunctions'

        # Internal helper names; plural reads better for these.
        'PSUseSingularNouns'
    )
}
