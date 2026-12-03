# Physical and off-tenant review answers — example
#
# Copy to Config/physical-review/<client-slug>.psd1 and fill in, or let
# Import-TPPhysicalReviewQuestionnaire.ps1 write it from a filled PDF. The
# file name is the client name slugged, the rule Config/manual-review uses:
# example.com -> example.com.psd1, "Acme Widgets" -> acme-widgets.psd1.
# Client answer files in this folder are ignored by git; only this example
# is tracked.
#
# Keys are the NIST 800-53 controls of Config/nist-physical.json that a
# Microsoft 365 scan cannot see, wholly (Scope Attested) or in part (Scope
# Hybrid). New-TPPhysicalReviewQuestionnaire.ps1 asks the questions; the
# answers land here.
#
# WHAT AN ANSWER DOES. The report's physical / device section shows it
# beside the control as "Attested, not verified": status, owner, date and
# evidence, as the client stated them. It creates no finding, changes no
# finding and moves no score. A Hybrid control keeps its tenant verdict;
# the attestation is shown beside it for the off-tenant part.
#
# Read with Import-PowerShellDataFile: data only, never executed.
#
# STATUS VALUES and REQUIRED FIELDS are the manual-review ones (see
# Config/manual-review/example.psd1):
#
#   Fully implemented / Partially implemented / Not implemented / Not assessed
#   Not applicable        REQUIRES NotApplicableReason.
#   Compensating control  REQUIRES CompensatingControl.
#   Risk accepted         REQUIRES RiskAcceptance, naming who accepted it
#                         and when the acceptance expires.
#
# AttestedDate is optional, yyyy-mm-dd: the day the answer was given. An
# answer missing a required field, or with a malformed date, is shown as
# incomplete and the control stays "Attestation required".
#
# Omitting a control is fine and honest: it stays "Attestation required".

@{

    Controls = @{

        'PE-3' = @{
            Status       = 'Fully implemented'
            Owner        = 'Office Manager'
            AttestedDate = '2026-11-02'
            Evidence     = 'Server cabinet locked; two keys held by the office manager and the MSP. Badge reader on the front door, codes changed after each departure (change log in the shared IT folder).'
        }

        'AC-18' = @{
            Status       = 'Partially implemented'
            Owner        = 'IT Manager'
            AttestedDate = '2026-11-02'
            Evidence     = 'Guest SSID isolated from the office VLAN. The staff SSID still uses a shared WPA2 password.'
            Poam = @{
                Weakness = 'Staff wireless uses a shared password that is not rotated when staff leave.'
                Remedy   = 'Move the staff SSID to WPA2/WPA3-Enterprise with individual sign-in.'
                Owner    = 'IT Manager'
                DueDate  = '2027-03-31'
            }
        }

        'MP-6' = @{
            Status         = 'Risk accepted'
            Owner          = 'Operations Director'
            AttestedDate   = '2026-11-02'
            RiskAcceptance = 'Accepted by the Operations Director until 2027-06-30: retired drives are stored locked pending a destruction vendor contract.'
        }
    }
}
