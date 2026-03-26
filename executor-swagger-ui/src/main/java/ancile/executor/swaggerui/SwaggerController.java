package ancile.executor.swaggerui;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SwaggerController {

    @GetMapping("/")
    public String hello() {
        return "Swagger UI is running!";
    }
}
