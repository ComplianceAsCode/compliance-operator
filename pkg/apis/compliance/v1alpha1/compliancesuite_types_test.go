package v1alpha1

import (
	. "github.com/onsi/ginkgo"
	. "github.com/onsi/gomega"
)

var _ = Describe("ComplianceSuite LowestCommonState", func() {
	suiteWithScanPhases := func(phases ...ComplianceScanStatusPhase) *ComplianceSuite {
		suite := &ComplianceSuite{}
		for _, phase := range phases {
			suite.Status.ScanStatuses = append(suite.Status.ScanStatuses, ComplianceScanStatusWrapper{
				ComplianceScanStatus: ComplianceScanStatus{Phase: phase},
			})
		}
		return suite
	}

	It("is PENDING for a suite without scans", func() {
		Expect(suiteWithScanPhases().LowestCommonState()).To(Equal(PhasePending))
	})

	It("is the least advanced phase of the scans", func() {
		Expect(suiteWithScanPhases(PhaseDone, PhaseRunning, PhaseAggregating).LowestCommonState()).To(Equal(PhaseRunning))
		Expect(suiteWithScanPhases(PhaseLaunching, PhaseDone).LowestCommonState()).To(Equal(PhaseLaunching))
		Expect(suiteWithScanPhases(PhaseDone, PhaseDone).LowestCommonState()).To(Equal(PhaseDone))
	})

	It("counts a scan that has no phase yet as PENDING", func() {
		Expect(suiteWithScanPhases("").LowestCommonState()).To(Equal(PhasePending))
		Expect(suiteWithScanPhases(PhaseDone, "").LowestCommonState()).To(Equal(PhasePending))
		Expect(suiteWithScanPhases("", PhaseRunning).LowestCommonState()).To(Equal(PhasePending))
	})
})
