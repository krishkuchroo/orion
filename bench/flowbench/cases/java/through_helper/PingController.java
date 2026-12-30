package bench;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PingController {

    @PostMapping("/ping")
    public String ping(@RequestParam String host) throws IOException {
        return pingHost(host);
    }

    private String pingHost(String host) throws IOException {
        String[] command = {"sh", "-c", "ping -c 1 " + host};
        Process process = Runtime.getRuntime().exec(command);
        return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }
}
