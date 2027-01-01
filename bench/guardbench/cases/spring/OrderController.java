package bench;

import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {

    @GetMapping("/orders")
    public String list() { return "all"; }

    @PostMapping("/orders")
    @PreAuthorize("hasRole('ADMIN')")
    public String create() { return "made"; }

    @GetMapping("/open")
    @PreAuthorize("permitAll()")
    public String open() { return "open"; }

    @DeleteMapping("/orders/{id}")
    @RolesAllowed("ADMIN")
    public String remove(@PathVariable String id) { return id; }

    @PutMapping("/orders/{id}")
    @Secured("ROLE_ADMIN")
    public String update(@PathVariable String id) { return id; }

    @GetMapping("/first")
    @Secured("IS_AUTHENTICATED_ANONYMOUSLY")
    public String first() { return "first"; }

    @GetMapping("/health")
    @PermitAll
    public String health() { return "ok"; }

    @PostMapping("/import")
    @Transactional
    @ResponseStatus
    public String bulk() { return "done"; }

    @RolesAllowed("AUDITOR")
    @RequestMapping("/audit")
    public String audit() { return "log"; }

    @GetMapping("/tenant")
    @TenantOnly
    public String tenant() { return "t"; }

    @PatchMapping("/orders/{id}")
    public String patch(@PathVariable String id) { return id; }

    @RolesAllowed("ADMIN")
    public String helper() { return "not a route"; }
}
