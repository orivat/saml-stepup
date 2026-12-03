package com.example.stepup;

import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;

import static com.example.stepup.SecurityConfig.STEPUP_TIMESTAMP;

@Service
public class StepUpService {

    private final StepUpApplication.StepUpProperties props;

    public StepUpService(StepUpApplication.StepUpProperties props) {
        this.props = props;
    }

    /** true if the user did a step-up (MFA) login within maxAge seconds */
    public boolean isStepUpValid(HttpSession session) {
        Instant stamp = (Instant) session.getAttribute(STEPUP_TIMESTAMP);
        if (stamp == null) {
            return false;
        }
        return stamp.plus(Duration.ofSeconds(props.getMaxAge())).isAfter(Instant.now());
    }

    /** Clear the step-up marker (e.g. after a one-time sensitive action). */
    public void invalidate(HttpSession session) {
        session.removeAttribute(STEPUP_TIMESTAMP);
    }
}
