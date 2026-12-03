package com.example.stepup;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.server.ResponseStatusException;

import java.security.Principal;

@Controller
public class StepUpController {

    private final StepUpService stepUpService;

    public StepUpController(StepUpService stepUpService) {
        this.stepUpService = stepUpService;
    }

    /** Normal page: any authenticated user can view. */
    @GetMapping("/")
    @ResponseBody
    public String home(Principal principal) {
        return """
            <html><body>
            <p>Hello, %s.</p>
            <p>Try <a href="/sensitive/transfer">/sensitive/transfer</a>
               (requires a recent MFA step-up).</p>
            </body></html>
            """.formatted(principal.getName());
    }

    /** Sensitive page (GET): show the action form if step-up is valid, otherwise trigger step-up. */
    @GetMapping("/sensitive/transfer")
    public String transferPage(HttpServletRequest request, Model model, Principal principal) {
        HttpSession session = request.getSession();
        if (!stepUpService.isStepUpValid(session)) {
            // Trigger the step-up entry point -> SAML AuthnRequest with ForceAuthn=true
            throw new StepUpRequiredException("step-up needed");
        }
        model.addAttribute("user", principal.getName());
        return "transfer";
    }

    /** Sensitive action (POST): only allowed with a valid step-up. */
    @PostMapping("/sensitive/transfer")
    @ResponseBody
    public String transfer(HttpServletRequest request, Principal principal) {
        HttpSession session = request.getSession();
        if (!stepUpService.isStepUpValid(session)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                "Step-up authentication required. Open GET /sensitive/transfer first.");
        }
        stepUpService.invalidate(session); // one-time use
        return "Money transferred by " + principal.getName() + " after verified MFA.";
    }

    @ExceptionHandler(StepUpRequiredException.class)
    public String handleStepUp(HttpServletRequest request) {
        // remember where the user wanted to go, then trigger a ForceAuthn
        // SAML flow with the MFA context class
        request.getSession(true).setAttribute(
                SecurityConfig.STEPUP_REDIRECT_AFTER, request.getRequestURI());
        return "redirect:/saml2/authenticate/myidp?stepup=true";
    }
}
