package ancile.executor.swaggerui;

import org.springdoc.core.models.GroupedOpenApi;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class SwaggerConfig {

    @Bean
    public GroupedOpenApi executorServices() {
        return GroupedOpenApi.builder()
                .group("Executor Services")
                .addOpenApiCustomizer(openApi -> openApi.setServers(null))
                .pathsToMatch("/executor/**")
                .build();
    }

    @Bean
    public GroupedOpenApi playbookServices() {
        return GroupedOpenApi.builder()
                .group("Playbook Services")
                .addOpenApiCustomizer(openApi -> openApi.setServers(null))
                .pathsToMatch("/playbook/**")
                .build();
    }

    @Bean
    public GroupedOpenApi agentManagerServices() {
        return GroupedOpenApi.builder()
                .group("Agent Manager Services")
                .addOpenApiCustomizer(openApi -> openApi.setServers(null))
                .pathsToMatch("/agent-manager/**")
                .build();
    }

    @Bean
    public GroupedOpenApi attackGeneratorServices() {
        return GroupedOpenApi.builder()
                .group("Attack Generator Services")
                .addOpenApiCustomizer(openApi -> openApi.setServers(null))
                .pathsToMatch("/attack-generator/**")
                .build();
    }
}
