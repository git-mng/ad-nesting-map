@{
    # Write-Host e' voluto: script interattivo / Write-Host is intended: interactive script
    ExcludeRules = @(
        'PSAvoidUsingWriteHost',
        'PSUseShouldProcessForStateChangingFunctions',
        'PSUseSingularNouns'
    )
}
