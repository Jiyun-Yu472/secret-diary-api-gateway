package com.secretdiary.apigateway.security;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;

public class KeycloakRoleConverter implements Converter<Jwt, Collection<GrantedAuthority>> {

  private final JwtGrantedAuthoritiesConverter scopeConverter = new JwtGrantedAuthoritiesConverter();

  @Override
  public Collection<GrantedAuthority> convert(Jwt jwt) {
    Set<GrantedAuthority> authorities = new LinkedHashSet<>(scopeConverter.convert(jwt));
    addRealmRoles(jwt, authorities);
    addClientRoles(jwt, authorities);
    return authorities;
  }

  private void addRealmRoles(Jwt jwt, Set<GrantedAuthority> authorities) {
    Map<String, Object> realmAccess = jwt.getClaim("realm_access");
    if (realmAccess == null) {
      return;
    }
    addRoles(realmAccess.get("roles"), authorities);
  }

  private void addClientRoles(Jwt jwt, Set<GrantedAuthority> authorities) {
    Map<String, Object> resourceAccess = jwt.getClaim("resource_access");
    if (resourceAccess == null) {
      return;
    }

    resourceAccess.values().stream()
        .filter(Map.class::isInstance)
        .map(Map.class::cast)
        .map(access -> access.get("roles"))
        .forEach(roles -> addRoles(roles, authorities));
  }

  private void addRoles(Object roles, Set<GrantedAuthority> authorities) {
    if (!(roles instanceof Collection<?> roleCollection)) {
      return;
    }

    roleCollection.stream()
        .filter(String.class::isInstance)
        .map(String.class::cast)
        .map(role -> "ROLE_" + role)
        .map(SimpleGrantedAuthority::new)
        .forEach(authorities::add);
  }
}
