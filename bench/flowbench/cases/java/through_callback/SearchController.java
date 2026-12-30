package bench;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SearchController {
    private final JdbcTemplate jdbc;

    public SearchController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/search")
    public CompletableFuture<List<Map<String, Object>>> search(@RequestParam String q) {
        return CompletableFuture.supplyAsync(() -> {
            String sql = "SELECT name FROM products WHERE name LIKE '%" + q + "%'";
            return jdbc.queryForList(sql);
        });
    }
}
