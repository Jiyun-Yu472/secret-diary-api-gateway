package com.secretdiary.apigateway.filter;

import java.util.stream.Collectors;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

@Component
public class AuthenticatedUserHeaderFilter implements GlobalFilter, Ordered {

  private static final String HEADER_SUB = "X-Member-Sub";
  private static final String HEADER_USERNAME = "X-Member-Username";
  private static final String HEADER_EMAIL = "X-Member-Email";
  private static final String HEADER_ROLES = "X-Member-Roles";

  @Override
  public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
    return exchange.getPrincipal()
        .cast(Authentication.class)
        .filter(Authentication::isAuthenticated)
        .map(authentication -> withAuthenticatedHeaders(exchange, authentication))
        .defaultIfEmpty(withoutTrustedHeaders(exchange))
        .flatMap(chain::filter);
  }

  @Override
  public int getOrder() {
    return Ordered.HIGHEST_PRECEDENCE + 20;
  }

  private ServerWebExchange withoutTrustedHeaders(ServerWebExchange exchange) {
    ServerHttpRequest request = exchange.getRequest().mutate()
        .headers(headers -> {
          headers.remove(HEADER_SUB);
          headers.remove(HEADER_USERNAME);
          headers.remove(HEADER_EMAIL);
          headers.remove(HEADER_ROLES);
        })
        .build();
    return exchange.mutate().request(request).build();
  }

  private ServerWebExchange withAuthenticatedHeaders(ServerWebExchange exchange, Authentication authentication) {
    ServerHttpRequest.Builder request = exchange.getRequest().mutate()
        .headers(headers -> {
          headers.remove(HEADER_SUB);
          headers.remove(HEADER_USERNAME);
          headers.remove(HEADER_EMAIL);
          headers.remove(HEADER_ROLES);

          if (authentication instanceof JwtAuthenticationToken jwtAuthentication) {
            Jwt jwt = jwtAuthentication.getToken();
            headers.set(HEADER_SUB, jwt.getSubject());
            setIfPresent(headers, HEADER_USERNAME, jwt.getClaimAsString("preferred_username"));
            setIfPresent(headers, HEADER_EMAIL, jwt.getClaimAsString("email"));
          }

          String roles = authentication.getAuthorities().stream()
              .map(GrantedAuthority::getAuthority)
              .filter(authority -> authority.startsWith("ROLE_"))
              .map(authority -> authority.substring("ROLE_".length()))
              .distinct()
              .collect(Collectors.joining(","));
          setIfPresent(headers, HEADER_ROLES, roles);
        });

    return exchange.mutate().request(request.build()).build();
  }

  private void setIfPresent(org.springframework.http.HttpHeaders headers, String name, String value) {
    if (value != null && !value.isBlank()) {
      headers.set(name, value);
    }
  }
}
