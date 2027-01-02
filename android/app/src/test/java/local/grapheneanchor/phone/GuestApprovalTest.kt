package local.grapheneanchor.phone

import org.junit.Test

class GuestApprovalTest {
    @Test fun strictManifestAndPathValidation() = GuestApprovalChecks.manifests()
    @Test fun everyFileHasASignedContentDigestAndUsbHasNone() = GuestApprovalChecks.contentDigests()
    @Test fun folderShareRequiresOneDirectoryIdentityAndExactTarget() = GuestApprovalChecks.folderShares()
    @Test fun signedRequestRequiresExactOpenVolumeAndPresence() = GuestApprovalChecks.controls()
    @Test fun twoDisksHaveSeparateApprovalsAndGuestAccess() = GuestApprovalChecks.parallelDisks()
    @Test fun backupsAreIndependentForegroundControls() = GuestApprovalChecks.backupPermissions()
    @Test fun signedColdBackupAndRestore() = VolumeBackupChecks.run()
    @Test fun backupBufferWipePreservesProofFraming() = GuestApprovalChecks.controlBufferWipe()
    @Test fun backupInterruptionsLockUntilFirstProofDelivery() = GuestApprovalChecks.backupInterruptions()
    @Test fun refusalTimeoutRevocationAndNormalClose() = GuestApprovalChecks.decisions()
    @Test fun approvedControlAndDataTimeoutsLockTheWorkspace() = GuestApprovalChecks.activeTimeouts()
}
