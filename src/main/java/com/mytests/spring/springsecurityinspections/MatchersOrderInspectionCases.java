package com.mytests.spring.springsecurityinspections;

import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Extra test cases for the "matchers order" inspection.
 * <p>https://youtrack.jetbrains.com/issue/IDEA-387927</p>
 * <p>Methods below are intentionally not wired as Spring beans (no {@code @Bean}/{@code @Configuration}) -
 * they only exist so the IDE inspection can be exercised against a variety of matcher orderings,
 * without affecting the real application context or {@code SpringBootTest}.</p>
 */
@SuppressWarnings("unused")
class MatchersOrderInspectionCases {

    // "**" wildcard before the exact path it subsumes -> the exact rule is unreachable: show warning!
    private SecurityFilterChain wildcardBeforeExactPath(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/orders/**").hasRole("USER")
                .requestMatchers("/orders/summary").hasRole("ADMIN") // will be ignored, show warning!
                .anyRequest().denyAll()
        );
        return http.build();
    }

    // exact path placed before the wildcard that would otherwise subsume it -> correct order, no warning
    private SecurityFilterChain exactPathBeforeWildcard(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/orders/summary").hasRole("ADMIN")
                .requestMatchers("/orders/**").hasRole("USER")
                .anyRequest().denyAll()
        );
        return http.build();
    }

    // single-segment "*" wildcard before the exact path it matches -> show warning!
    private SecurityFilterChain singleSegmentWildcardBeforeExactPath(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/api/*/details").hasRole("USER")
                .requestMatchers("/api/orders/details").hasRole("ADMIN") // will be ignored, show warning!
                .anyRequest().denyAll()
        );
        return http.build();
    }

    // nested "**" wildcards: broader subtree declared before a narrower nested subtree -> show warning!
    private SecurityFilterChain nestedDoubleWildcardOverlap(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/secure/**").hasRole("USER")
                .requestMatchers("/secure/admin/**").hasRole("ADMIN") // will be ignored, show warning!
                .anyRequest().denyAll()
        );
        return http.build();
    }

    // matcher without an HTTP method (matches ANY method) before a method-specific matcher on the same path -> show warning!
    private SecurityFilterChain anyMethodBeforeSpecificMethodSamePath(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/accounts/close").hasRole("USER")
                .requestMatchers(HttpMethod.DELETE, "/accounts/close").hasRole("ADMIN") // will be ignored, show warning!
                .anyRequest().denyAll()
        );
        return http.build();
    }

    // exact duplicate matcher (same method + path) repeated with a different role -> second is completely unreachable: show warning!
    private SecurityFilterChain duplicateExactMatcher(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers(HttpMethod.GET, "/duplicate").hasRole("USER")
                .requestMatchers(HttpMethod.GET, "/duplicate").hasRole("ADMIN") // will be ignored, show warning!
                .anyRequest().denyAll()
        );
        return http.build();
    }

    // multi-path matcher: one of several patterns in the array overlaps a later, more specific matcher -> show warning!
    private SecurityFilterChain multiPathMatcherOverlapsLaterSpecificMatcher(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/a/**", "/b/**").hasRole("USER")
                .requestMatchers("/a/specific").hasRole("ADMIN") // will be ignored, show warning!
                .anyRequest().denyAll()
        );
        return http.build();
    }

    // paths overlap, but the HTTP methods are mutually exclusive -> no warning, GET and POST never compete for the same request
    private SecurityFilterChain sameGeneralPathDifferentMethodsNoOverlap(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers(HttpMethod.GET, "/items/**").hasRole("USER")
                .requestMatchers(HttpMethod.POST, "/items/new").hasRole("ADMIN")
                .anyRequest().denyAll()
        );
        return http.build();
    }

    // structurally "general looking" pattern, but paths don't actually overlap -> no warning
    private SecurityFilterChain disjointPatternsNoOverlap(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/foo/**").hasRole("USER")
                .requestMatchers("/bar/exact").hasRole("ADMIN")
                .anyRequest().denyAll()
        );
        return http.build();
    }

    // edge case: a method-scoped wildcard (GET only) is followed by an any-method exact path on the same subtree.
    // GET requests to /reports/quarterly are shadowed by the first rule, but POST/PUT/etc. still reach the second one -
    // only a *partial* overlap, useful to verify how the inspection treats matchers that overlap for some methods only.
    private SecurityFilterChain methodScopedWildcardPartiallyOverlapsAnyMethodExactPath(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers(HttpMethod.GET, "/reports/**").hasRole("USER")
                .requestMatchers("/reports/quarterly").hasRole("ADMIN") // GET requests here are ignored, verify inspection behavior
                .anyRequest().denyAll()
        );
        return http.build();
    }

    // realistic chain, every rule ordered from most specific to least specific -> no warnings anywhere (false-positive sanity check)
    private SecurityFilterChain wellOrderedRealisticChainNoWarnings(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/", "/home", "/login").permitAll()
                .requestMatchers(HttpMethod.GET, "/orders/summary").hasRole("ADMIN")
                .requestMatchers(HttpMethod.GET, "/orders/**").hasRole("USER")
                .requestMatchers(HttpMethod.POST, "/orders/**").hasRole("ADMIN")
                .requestMatchers("/reports/quarterly").hasRole("ADMIN")
                .requestMatchers(HttpMethod.GET, "/reports/**").hasRole("USER")
                .anyRequest().authenticated()
        );
        return http.build();
    }
}
