// SPDX-FileCopyrightText: 2026 Dédale Solutions
// SPDX-License-Identifier: EUPL-1.2
package arckit.arcauth.infrastructure.ldap;

import arckit.arcauth.application.AuthenticationService;
import arckit.arcauth.domain.exception.InvalidCredentialsException;
import arckit.arcauth.domain.model.AccessToken;
import arckit.arcauth.domain.model.AuthenticatedUser;
import arckit.arcauth.domain.service.RoleMapper;
import arckit.arcauth.infrastructure.jwt.NimbusJwtSigner;
import arckit.arcauth.infrastructure.jwt.RsaKeys;
import arckit.arcauth.infrastructure.limiter.InMemoryLoginAttemptLimiter;
import com.nimbusds.jwt.SignedJWT;
import org.apache.directory.server.annotations.CreateLdapServer;
import org.apache.directory.server.annotations.CreateTransport;
import org.apache.directory.server.core.annotations.ApplyLdifs;
import org.apache.directory.server.core.annotations.ContextEntry;
import org.apache.directory.server.core.annotations.CreateDS;
import org.apache.directory.server.core.annotations.CreatePartition;
import org.apache.directory.server.core.integ.AbstractLdapTestUnit;
import org.apache.directory.server.core.integ.ApacheDSTestExtension;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.ldap.core.support.LdapContextSource;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Mode multi-entreprise : chaque entreprise a sa branche ({@code ou=<entreprise>}) pour les utilisateurs
 * et pour les groupes. Un utilisateur n'est jamais trouvé dans la branche d'une autre entreprise.
 */
@ExtendWith(ApacheDSTestExtension.class)
@CreateDS(
        name = "arc-auth-multi",
        partitions = @CreatePartition(
                name = "arc",
                suffix = "dc=arc,dc=local",
                contextEntry = @ContextEntry(entryLdif =
                        "dn: dc=arc,dc=local\n" +
                        "dc: arc\n" +
                        "objectClass: top\n" +
                        "objectClass: domain\n\n")))
@CreateLdapServer(transports = @CreateTransport(protocol = "LDAP"))
@ApplyLdifs({
        "dn: ou=acme,dc=arc,dc=local",
        "objectClass: top",
        "objectClass: organizationalUnit",
        "ou: acme",
        "",
        "dn: ou=globex,dc=arc,dc=local",
        "objectClass: top",
        "objectClass: organizationalUnit",
        "ou: globex",
        "",
        "dn: ou=people,ou=acme,dc=arc,dc=local",
        "objectClass: top",
        "objectClass: organizationalUnit",
        "ou: people",
        "",
        "dn: ou=groups,ou=acme,dc=arc,dc=local",
        "objectClass: top",
        "objectClass: organizationalUnit",
        "ou: groups",
        "",
        "dn: ou=people,ou=globex,dc=arc,dc=local",
        "objectClass: top",
        "objectClass: organizationalUnit",
        "ou: people",
        "",
        "dn: ou=groups,ou=globex,dc=arc,dc=local",
        "objectClass: top",
        "objectClass: organizationalUnit",
        "ou: groups",
        "",
        "dn: uid=alice,ou=people,ou=acme,dc=arc,dc=local",
        "objectClass: top",
        "objectClass: person",
        "objectClass: organizationalPerson",
        "objectClass: inetOrgPerson",
        "uid: alice",
        "cn: Alice Acme",
        "sn: Acme",
        "userPassword: secret-acme",
        "",
        "dn: uid=alice,ou=people,ou=globex,dc=arc,dc=local",
        "objectClass: top",
        "objectClass: person",
        "objectClass: organizationalPerson",
        "objectClass: inetOrgPerson",
        "uid: alice",
        "cn: Alice Globex",
        "sn: Globex",
        "userPassword: secret-globex",
        "",
        "dn: uid=bob,ou=people,ou=acme,dc=arc,dc=local",
        "objectClass: top",
        "objectClass: person",
        "objectClass: organizationalPerson",
        "objectClass: inetOrgPerson",
        "uid: bob",
        "cn: Bob Acme",
        "sn: Acme",
        "userPassword: secret-bob",
        "",
        "dn: cn=arc-admins,ou=groups,ou=acme,dc=arc,dc=local",
        "objectClass: top",
        "objectClass: groupOfNames",
        "cn: arc-admins",
        "member: uid=alice,ou=people,ou=acme,dc=arc,dc=local",
        "",
        "dn: cn=arc-readers,ou=groups,ou=globex,dc=arc,dc=local",
        "objectClass: top",
        "objectClass: groupOfNames",
        "cn: arc-readers",
        "member: uid=alice,ou=people,ou=globex,dc=arc,dc=local",
        ""
})
public class LdapMultiCompanyIntegrationTest extends AbstractLdapTestUnit {

    private static final String USERS = "ou=people,ou={company},dc=arc,dc=local";
    private static final String GROUPS = "ou=groups,ou={company},dc=arc,dc=local";

    private LdapUserAuthenticator authenticator;

    @BeforeEach
    void setUp() {
        authenticator = new LdapUserAuthenticator(contextSource(getLdapServer().getPort()), USERS, "(uid={0})", GROUPS);
    }

    @Test
    void findsTheUserOnlyInTheBranchOfHisCompany() {
        Optional<AuthenticatedUser> acme = authenticator.authenticate("acme", "alice", "secret-acme");

        assertThat(acme).isPresent();
        assertThat(acme.get().displayName()).isEqualTo("Alice Acme");
        assertThat(acme.get().groups()).containsExactly("arc-admins");

        // Même identifiant, autre entreprise : autre personne, autres groupes.
        Optional<AuthenticatedUser> globex = authenticator.authenticate("globex", "alice", "secret-globex");
        assertThat(globex).isPresent();
        assertThat(globex.get().displayName()).isEqualTo("Alice Globex");
        assertThat(globex.get().groups()).containsExactly("arc-readers");
    }

    @Test
    void refusesThePasswordOfAnotherCompany() {
        assertThat(authenticator.authenticate("acme", "alice", "secret-globex")).isEmpty();
        assertThat(authenticator.authenticate("globex", "bob", "secret-bob")).isEmpty();
    }

    @Test
    void tokenCarriesTheCompanyAndOnlyItsRoles() throws Exception {
        AuthenticationService service = multiCompanyService();

        AccessToken token = service.issueToken("acme", "alice", "secret-acme", "127.0.0.1");

        SignedJWT jwt = SignedJWT.parse(token.value());
        assertThat(jwt.getJWTClaimsSet().getStringClaim("company")).isEqualTo("acme");
        assertThat(jwt.getJWTClaimsSet().getStringListClaim("roles")).containsExactly("ARC_ADMIN");
    }

    @Test
    void refusesMalformedOrMissingCompany() {
        AuthenticationService service = multiCompanyService();

        for (String company : new String[] {null, "", "ACME", "acme)(uid=*", "a", "../globex", "acme,ou=globex"}) {
            assertThatThrownBy(() -> service.issueToken(company, "alice", "secret-acme", "127.0.0.1"))
                    .isInstanceOf(InvalidCredentialsException.class);
        }
    }

    @Test
    void unknownCompanyIsRefusedLikeBadCredentials() {
        assertThatThrownBy(() -> multiCompanyService().issueToken("initech", "alice", "secret-acme", "127.0.0.1"))
                .isInstanceOf(InvalidCredentialsException.class);
    }

    private AuthenticationService multiCompanyService() {
        NimbusJwtSigner signer = new NimbusJwtSigner(RsaKeys.generate(), null, List.of());
        return new AuthenticationService(authenticator, signer, signer,
                new InMemoryLoginAttemptLimiter(50, 50, Duration.ofMinutes(5), Clock.systemUTC()),
                new RoleMapper("arc-admins", "arc-publishers", "arc-readers"),
                Clock.systemUTC(), "https://arc-auth.test", "arc", Duration.ofMinutes(15), "default", true);
    }

    private static LdapContextSource contextSource(int port) {
        LdapContextSource source = new LdapContextSource();
        source.setUrl("ldap://localhost:" + port);
        source.setUserDn("uid=admin,ou=system");
        source.setPassword("secret");
        source.afterPropertiesSet();
        return source;
    }
}
