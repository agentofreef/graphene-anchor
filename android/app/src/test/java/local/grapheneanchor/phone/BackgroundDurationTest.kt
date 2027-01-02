package local.grapheneanchor.phone

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BackgroundDurationTest {
    private val presets = listOf(300, 600, 1_200, 1_800, 3_600, 7_200, 10_800)

    @Test fun onlyPresetsSurviveReadingPreferences() {
        assertEquals(presets, BackgroundDuration.PRESETS_SECONDS)
        assertEquals(1_200, BackgroundDuration.DEFAULT_SECONDS)
        assertEquals(10_800, BackgroundDuration.MAX_SECONDS)
        for (seconds in -1..10_801) {
            val expected = if (seconds in presets) seconds else 1_200
            assertEquals(expected, BackgroundDuration.fromStored(seconds))
        }
    }

    @Test fun deadlineCannotExceedTheSelectedDuration() {
        val start = 123_456L
        for (seconds in presets) {
            val deadline = start + seconds * 1_000L
            assertTrue(ContinuationProof.acceptsWindow(start, deadline, seconds))
            assertFalse(ContinuationProof.acceptsWindow(start, deadline + 1, seconds))
            assertTrue(ContinuationProof.acceptsWindow(deadline - 1, deadline, seconds))
            assertFalse(ContinuationProof.acceptsWindow(deadline, deadline, seconds))
            assertFalse(ContinuationProof.acceptsWindow(deadline + 1, deadline, seconds))
        }
    }

    @Test fun nonPresetDurationsCannotStartEvenAShortWindow() {
        for (seconds in listOf(Int.MIN_VALUE, -1, 0, 15, 299, 1_201, 10_799, 10_801, Int.MAX_VALUE)) {
            assertFalse(ContinuationProof.acceptsWindow(0, 1, seconds))
        }
    }
}
