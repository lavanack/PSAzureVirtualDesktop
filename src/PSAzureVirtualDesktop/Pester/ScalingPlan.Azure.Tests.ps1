param (
    [Parameter(Mandatory)]
    [HostPool[]] $HostPool
)

BeforeDiscovery {
    $ScalingPlanHostPools = $HostPool | Where-Object -FilterScript {
        $_.ScalingPlan
    }
}

Describe "<_.Name> HostPool - ScalingPlans" -ForEach $ScalingPlanHostPools {

    BeforeAll {
        $ScalingPlanParams = @{
            HostPoolName      = $_.Name
            ResourceGroupName = $_.GetResourceGroupName()
            ErrorAction       = 'SilentlyContinue'
        }

        $ScalingPlan = Get-AzWvdScalingPlan @ScalingPlanParams

        $DiagnosticSettings = if ($ScalingPlan) {
            @(Get-AzDiagnosticSetting -ResourceId $ScalingPlan.Id -ErrorAction SilentlyContinue)
        }
        else {
            @()
        }
    }

    Context '<_.Name>' {

        It '<_.Name> HostPool has the right ScalingPlan' {
            $ScalingPlan.Name | Should -Be $_.GetAzAvdScalingPlanName()
        }

        It 'ScalingPlan has allLogs enabled and sends logs to a LAW' {

            $MatchingSettings = @(
                $DiagnosticSettings | Where-Object {
                    $_.WorkspaceId -and
                    @(
                        $_.Log | Where-Object {
                            $_.CategoryGroup -eq 'allLogs' -and
                            $_.Enabled -eq $true
                        }
                    ).Count -gt 0
                }
            )

            $MatchingSettings.Count | Should -BeGreaterThan 0
        }
    }
}