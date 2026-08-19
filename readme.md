# Spring Security support issues
1. Inspection: check the rules order
   https://youtrack.jetbrains.com/issue/IDEA-387927/Spring-Security-provide-inspection-that-checks-the-matchers-order
2. anyRequest() should be at the last position
   https://youtrack.jetbrains.com/issue/IDEA-379153/Spring-Security-show-error-for-requestMatchers-after-anyRequest
3. `{*..}` and `**` wildcards should not occur in the middle of the path
   https://youtrack.jetbrains.com/issue/IDEA-386312/Add-inspection-for-Spring-Security-Paths
4. Incorrect `{*var}` treating
   https://youtrack.jetbrains.com/issue/IDEA-387932/Spring-Security-incorrect-matching-URLs-detecting-for-..-patterns

Parent for

IDEA-338594
Spring Security: requestMatchers(): no shields are shown in case of explicit array initializer as parameter

IDEA-375620
Spring method security annotations do not recognise "this" in SpEL expressions

IDEA-379153
Spring Security: show error for requestMatchers after anyRequest

IDEA-387927
Spring Security: provide inspection that checks the matchers order

IDEA-387993
Spring Security: support requestMatchers(RequestMatcher... requestMatchers) syntax

IDEA-387994
Spring security: inject RegExp into new RegexRequestMatcher(pattern)

TEST  order of requestMatchers 
https://youtrack.jetbrains.com/issue/IDEA-387927/Spring-Security-provide-inspection-that-checks-the-matchers-order:

@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws
Exception {
http
.csrf(csrf -> csrf.disable())
.httpBasic(Customizer.withDefaults())
.authorizeHttpRequests(authorize -> authorize
.requestMatchers("/","/home").permitAll()
.requestMatchers(HttpMethod.POST, "/home").hasRole("USER") // will be
ignored, show warning!
.requestMatchers(HttpMethod.GET, "/test1/**").hasRole("USER")
.requestMatchers(HttpMethod.GET, "/test1/test2").hasRole("ADMIN") //
will be ignored, show warning!
//.anyRequest().authenticated() // should be at the last position: show
error
.requestMatchers(HttpMethod.GET, "/test2/{*var}").hasRole("MASTER") //
not all matching endpoints are found: {*..} == **, not *
.requestMatchers(HttpMethod.GET, "/{*var}/test3").hasRole("GUEST") //
not all matching endpoints are found: {*..} == **, not *
.requestMatchers(HttpMethod.GET, "/aaa/{*var}/test3").hasRole("USER") //
show error! - ok
.anyRequest().denyAll()
);
// .formLogin(Customizer.withDefaults());
return http.build();
}

Steps:
Open SecurityConfig
Open MatchersOrderInspectionCases

Expected Result:

This security rule is unreachable: it is already covered by the earlier matcher
for:
.requestMatchers(HttpMethod.POST, "/home").hasRole("USER")
.requestMatchers(HttpMethod.GET, "/test1/test2").hasRole("ADMIN")
'{*...}' or '**' pattern elements should be placed at the start or end of the pattern
for .requestMatchers(HttpMethod.GET, "/aaa/{*var}/test3").hasRole("USER")
This security rule is unreachable: it is already covered by the earlier matcher
for:
wildcardBeforeExactPath
singleSegmentWildcardBeforeExactPath
nestedDoubleWildcardOverlap
anyMethodBeforeSpecificMethodSamePath
duplicateExactMatcher
multiPathMatcherOverlapsLaterSpecificMatcher
No warnings for:
exactPathBeforeWildcard
sameGeneralPathDifferentMethodsNoOverlap
disjointPatternsNoOverlap
wellOrderedRealisticChainNoWarnings

Test  inject RegExp into new RegexRequestMatcher(pattern):
https://youtrack.jetbrains.com/issue/IDEA-387994/Spring-security-inject-RegExp-into-newRegexRequestMatcherpattern


@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws
Exception {
http
.csrf(csrf -> csrf.disable())
.httpBasic(Customizer.withDefaults())
.authorizeHttpRequests(authorize -> authorize
.requestMatchers("/","/home").permitAll()
.requestMatchers(HttpMethod.POST, "/home").hasRole("USER") // will be
ignored, show warning!
.requestMatchers(HttpMethod.GET, "/test1/**").hasRole("USER")
.requestMatchers(HttpMethod.GET, "/test1/test2").hasRole("ADMIN") //
will be ignored, show warning!
//.anyRequest().authenticated() // should be at the last position: show
error
.requestMatchers(HttpMethod.GET, "/test2/{*var}").hasRole("MASTER") //
not all matching endpoints are found: {*..} == **, not *
.requestMatchers(HttpMethod.GET, "/{*var}/test3").hasRole("GUEST") //
not all matching endpoints are found: {*..} == **, not *
.requestMatchers(HttpMethod.GET, "/aaa/{*var}/test3").hasRole("USER") //
show error! - ok
.requestMatchers(new RegexRequestMatcher("/regex/v[0-9]+/.*",
"GET")).hasRole("USER")
.anyRequest().denyAll()
);
// .formLogin(Customizer.withDefaults());
return http.build();
}

Steps:

Open SecurityConfig
Expected Result: RegExp injection available


Test navigation and shield icons for requestMatchers:

https://youtrack.jetbrains.com/issue/IDEA-387993/Spring-Security-supportrequestMatchersRequestMatcher...-requestMatchers-syntax
https://youtrack.jetbrains.com/issue/IDEA-338594/Spring-Security-requestMatchers-no-shieldsare-shown-in-case-of-explicit-array-initializer-as-parameter


Steps:

Navigate to SecurityFilterChain
Click on shield icon
Navigate
Expected Result:

click on shield icon show endpoints
navigation works