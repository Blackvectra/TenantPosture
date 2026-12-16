# AI readiness rules — example for a fictitious client (contoso.com).
#
# Copy to Config/ai-readiness/<client-slug>.psd1 (the slug of -ClientName:
# lowercase, anything other than a-z, 0-9, '.', '_' and '-' becomes '-'), or
# pass the file with New-TPAiReadinessReview.ps1 -AiReadinessRules <path>.
# Check it without rendering: -AiReadinessRules <path> -ValidateOnly.
#
# The file is read with Import-PowerShellDataFile and never executed. The key
# set is closed: an unknown key, a missing DeclaredBy or DeclaredOn, or a bad
# date refuses the whole file. Every block may carry ReviewDate (yyyy-MM-dd);
# a block past it is still applied and shown as "review overdue".
#
# Client copies are git-ignored: they record client decisions and may name
# accounts. Only this example is tracked.
@{
    FormatVersion = 1

    # The conditions an account must meet to be ready for Microsoft Copilot.
    # EligibleLicense is always on. MfaEnforced can be dropped only with a
    # reason. DeviceCompliant is off unless declared. AppActivity counts use
    # of the named apps in the last 7, 30, 90 or 180 days.
    Conditions = @{
        DeclaredBy      = 'Jordan Example, IT manager'
        DeclaredOn      = '2026-11-02'
        ReviewDate      = '2027-05-02'
        MfaEnforced     = $true
        DeviceCompliant = $false
        AppActivity     = @{ Apps = @('Teams', 'Outlook'); PeriodDays = 30 }
    }

    # Named accounts left out of readiness, each with a kind and a reason.
    # Groups and patterns are not allowed.
    Exclusions = @{
        DeclaredBy = 'Jordan Example, IT manager'
        DeclaredOn = '2026-11-02'
        Accounts   = @(
            @{ UPN = 'frontdesk@contoso.com'; Kind = 'Shared'; Reason = 'Shared reception mailbox; no Copilot seat planned.' }
        )
    }

    # Rollout groups in priority order, each by exactly one of an Entra group
    # object id or a department.
    RolloutGroups = @{
        DeclaredBy = 'Jordan Example, IT manager'
        DeclaredOn = '2026-11-02'
        Groups     = @(
            @{ Name = 'Pilot'; Priority = 1; EntraGroupId = '00000000-0000-0000-0000-000000000001' }
            @{ Name = 'Finance'; Priority = 2; Department = 'Finance' }
        )
    }

    # AI tools outside Microsoft 365. Vendor answers are Yes, No or Not known,
    # each with where the answer came from.
    ThirdPartyAI = @{
        DeclaredBy = 'Jordan Example, IT manager'
        DeclaredOn = '2026-11-02'
        Tools      = @(
            @{
                Name          = 'Example Notes AI'
                Status        = 'Planned'
                VendorAnswers = @{
                    PromptRetention      = @{ Answer = 'Not known'; Source = 'Vendor questionnaire sent 2026-10-20, not answered' }
                    TrainsOnBusinessData = @{ Answer = 'No'; Source = 'Vendor data processing addendum, section 4' }
                }
            }
        )
    }

    # The organization's own decisions, by review area. Status is Decided,
    # In progress or Not decided. An area left out reads "Not recorded".
    OrganizationalDecisions = @{
        DeclaredBy       = 'Jordan Example, IT manager'
        DeclaredOn       = '2026-11-02'
        'approved-tools' = @{ Status = 'Decided'; Owner = 'Operations director'; Summary = 'Microsoft Copilot is the only approved AI tool for business data.' }
        'human-review'   = @{ Status = 'In progress'; Owner = 'Compliance lead'; Summary = 'Draft rule for checking AI output before it is sent to clients.' }
    }
}
