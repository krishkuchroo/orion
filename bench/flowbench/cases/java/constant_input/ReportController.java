package bench;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ReportController {
    private static final String TOP_PRODUCTS =
        "SELECT name, sold FROM products ORDER BY sold DESC LIMIT 10";

    private final JdbcTemplate jdbc;

    public ReportController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/report")
    public Map<String, Object> report(@RequestParam String title) {
        List<Map<String, Object>> rows = jdbc.queryForList(TOP_PRODUCTS);
        return Map.of("title", title, "rows", rows);
    }
}
