// SPDX-FileCopyrightText: 2026 Dédale Solutions
// SPDX-License-Identifier: EUPL-1.2
package arckit.arcauth.application;

import arckit.arcauth.domain.exception.InvalidCredentialsException;
import arckit.arcauth.domain.exception.TooManyAttemptsException;
import arckit.arcauth.domain.model.AccessToken;
import arckit.arcauth.domain.model.AttemptKey;
import arckit.arcauth.domain.model.AuthenticatedUser;
import arckit.arcauth.domain.model.TokenClaims;
import arckit.arcauth.domain.port.LoginAttemptLimiterPort;
import arckit.arcauth.domain.port.PublicKeySetPort;
import arckit.arcauth.domain.port.TokenSignerPort;
import arckit.arcauth.domain.port.UserAuthenticatorPort;
import arckit.arcauth.domain.service.RoleMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class AuthenticationServiceTest {

    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");

    private final UserAuthenticatorPort authenticator = mock(UserAuthenticatorPort.class);
    private final TokenSignerPort signer = mock(TokenSignerPort.class);
    private final PublicKeySetPort publicKeys = mock(PublicKeySetPort.class);
    private final LoginAttemptLimiterPort limiter = mock(LoginAttemptLimiterPort.class);

    private AuthenticationService service;

    @BeforeEach
    void setUp() {
        service = new AuthenticationService(authenticator, signer, publicKeys, limiter,
                new RoleMapper("arc-admins", "arc-publishers", "arc-readers"),
                Clock.fixed(NOW, ZoneOffset.UTC), "https://arc-auth.test", "arc", Duration.ofMinutes(15));
        when(signer.sign(any())).thenReturn("signed.jwt.value");
    }

    @Test
    void issuesTokenWithRolesFromGroups() {
        when(authenticator.authenticate("alice", "pw"))
                .thenReturn(Optional.of(new AuthenticatedUser("alice", "Alice Martin", Set.of("arc-admins", "arc-readers"))));

        AccessToken token = service.issueToken("alice", "pw", "10.0.0.1");

        assertThat(token.value()).isEqualTo("signed.jwt.value");
        assertThat(token.expiresInSeconds()).isEqualTo(900);

        ArgumentCaptor<TokenClaims> captor = ArgumentCaptor.forClass(TokenClaims.class);
        verify(signer).sign(captor.capture());
        TokenClaims claims = captor.getValue();
        assertThat(claims.issuer()).isEqualTo("https://arc-auth.test");
        assertThat(claims.audience()).isEqualTo("arc");
        assertThat(claims.subject()).isEqualTo("alice");
        assertThat(claims.name()).isEqualTo("Alice Martin");
        assertThat(claims.roles()).containsExactly("ARC_ADMIN", "ARC_READER");
        assertThat(claims.issuedAt()).isEqualTo(NOW);
        assertThat(claims.notBefore()).isEqualTo(NOW);
        assertThat(claims.expiresAt()).isEqualTo(NOW.plus(Duration.ofMinutes(15)));
        assertThat(claims.tokenId()).isNotBlank();
        assertThat(claims.company()).isEqualTo("default");
        verify(limiter).reset(AttemptKey.ofIdentifier("alice"));
    }

    @Test
    void singleCompanyModeIgnoresTheRequestedCompany() {
        service = singleCompanyService("acme");
        when(authenticator.authenticate("alice", "pw")).thenReturn(Optional.of(
                new AuthenticatedUser("alice", "Alice", Set.of("arc-readers"))));

        service.issueToken("globex", "alice", "pw", "10.0.0.1");

        ArgumentCaptor<TokenClaims> captor = ArgumentCaptor.forClass(TokenClaims.class);
        verify(signer).sign(captor.capture());
        assertThat(captor.getValue().company()).isEqualTo("acme");
        verify(authenticator, never()).authenticate(anyString(), anyString(), anyString());
    }

    @Test
    void singleCompanyModeRejectsAnInvalidConfiguredCompany() {
        assertThatThrownBy(() -> singleCompanyService("Acme Corp")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void multiCompanyModeAuthenticatesInTheRequestedCompany() {
        service = multiCompanyService();
        when(authenticator.authenticate("acme", "alice", "pw")).thenReturn(Optional.of(
                new AuthenticatedUser("alice", "Alice", Set.of("arc-readers"))));

        service.issueToken("acme", "alice", "pw", "10.0.0.1");

        ArgumentCaptor<TokenClaims> captor = ArgumentCaptor.forClass(TokenClaims.class);
        verify(signer).sign(captor.capture());
        assertThat(captor.getValue().company()).isEqualTo("acme");
        // Le compteur d'échecs est propre à l'entreprise : deux "alice" ne se bloquent pas entre eux.
        verify(limiter).reset(AttemptKey.ofIdentifier("acme/alice"));
    }

    @Test
    void multiCompanyModeRefusesAMissingOrMalformedCompanyWithoutQueryingTheDirectory() {
        service = multiCompanyService();

        assertThatThrownBy(() -> service.issueToken(null, "alice", "pw", "10.0.0.1"))
                .isInstanceOf(InvalidCredentialsException.class);
        assertThatThrownBy(() -> service.issueToken("Acme)(uid=*", "alice", "pw", "10.0.0.1"))
                .isInstanceOf(InvalidCredentialsException.class);

        verifyNoInteractions(authenticator);
        verifyNoInteractions(signer);
    }

    private AuthenticationService singleCompanyService(String company) {
        return new AuthenticationService(authenticator, signer, publicKeys, limiter,
                new RoleMapper("arc-admins", "arc-publishers", "arc-readers"),
                Clock.fixed(NOW, ZoneOffset.UTC), "https://arc-auth.test", "arc", Duration.ofMinutes(15),
                company, false);
    }

    private AuthenticationService multiCompanyService() {
        return new AuthenticationService(authenticator, signer, publicKeys, limiter,
                new RoleMapper("arc-admins", "arc-publishers", "arc-readers"),
                Clock.fixed(NOW, ZoneOffset.UTC), "https://arc-auth.test", "arc", Duration.ofMinutes(15),
                "default", true);
    }

    @Test
    void issuesOwnerTokenWithProductPerimeter() {
        service = new AuthenticationService(authenticator, signer, publicKeys, limiter,
                new RoleMapper("arc-admins", "arc-publishers", "arc-readers", "arc-owner-"),
                Clock.fixed(NOW, ZoneOffset.UTC), "https://arc-auth.test", "arc", Duration.ofMinutes(15));
        when(authenticator.authenticate("carol", "pw")).thenReturn(Optional.of(
                new AuthenticatedUser("carol", "Carol", Set.of("arc-owner-paie", "arc-owner-compta"))));

        service.issueToken("carol", "pw", "10.0.0.1");

        ArgumentCaptor<TokenClaims> captor = ArgumentCaptor.forClass(TokenClaims.class);
        verify(signer).sign(captor.capture());
        assertThat(captor.getValue().roles()).containsExactly("ARC_OWNER");
        assertThat(captor.getValue().products()).containsExactly("compta", "paie");
    }

    @Test
    void rejectsWrongPasswordAndCountsFailures() {
        when(authenticator.authenticate("alice", "bad")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.issueToken("alice", "bad", "10.0.0.1"))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(limiter).recordFailure(AttemptKey.ofAddress("10.0.0.1"));
        verify(limiter).recordFailure(AttemptKey.ofIdentifier("alice"));
        verify(signer, never()).sign(any());
    }

    @Test
    void neverSendsBlankCredentialsToTheDirectory() {
        assertThatThrownBy(() -> service.issueToken("alice", "", "10.0.0.1"))
                .isInstanceOf(InvalidCredentialsException.class);
        assertThatThrownBy(() -> service.issueToken("alice", null, "10.0.0.1"))
                .isInstanceOf(InvalidCredentialsException.class);
        assertThatThrownBy(() -> service.issueToken(" ", "pw", "10.0.0.1"))
                .isInstanceOf(InvalidCredentialsException.class);

        verifyNoInteractions(authenticator);
        verifyNoInteractions(signer);
    }

    @Test
    void rejectsUserWithoutArcRole() {
        when(authenticator.authenticate("carl", "pw"))
                .thenReturn(Optional.of(new AuthenticatedUser("carl", "Carl", Set.of("finance"))));

        assertThatThrownBy(() -> service.issueToken("carl", "pw", "10.0.0.1"))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(signer, never()).sign(any());
    }

    @Test
    void refusesWithoutQueryingDirectoryWhenAddressIsBlocked() {
        when(limiter.isBlocked(AttemptKey.ofAddress("10.0.0.1"))).thenReturn(true);

        assertThatThrownBy(() -> service.issueToken("alice", "pw", "10.0.0.1"))
                .isInstanceOf(TooManyAttemptsException.class);

        verify(authenticator, never()).authenticate(anyString(), anyString());
    }

    @Test
    void refusesWhenIdentifierIsBlocked() {
        when(limiter.isBlocked(AttemptKey.ofIdentifier("alice"))).thenReturn(true);

        assertThatThrownBy(() -> service.issueToken("Alice", "pw", "10.0.0.2"))
                .isInstanceOf(TooManyAttemptsException.class);

        verify(authenticator, never()).authenticate(anyString(), anyString());
    }
}
