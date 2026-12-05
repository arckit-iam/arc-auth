// SPDX-FileCopyrightText: 2026 Dédale Solutions
// SPDX-License-Identifier: EUPL-1.2
package arckit.arcauth.domain.model;

import java.util.regex.Pattern;

/**
 * Identifiant technique d'une entreprise : minuscules, chiffres et tirets, 2 à 40 caractères,
 * commençant par une lettre ou un chiffre. Il figure dans le jeton, les chemins d'annuaire et les
 * noms de topics ; son format strict interdit toute injection dans un filtre ou un DN LDAP.
 */
public final class CompanyId {

    /** Entreprise d'un déploiement mono-entreprise. */
    public static final String DEFAULT = "default";

    private static final Pattern FORMAT = Pattern.compile("[a-z0-9][a-z0-9-]{1,39}");

    private CompanyId() {
    }

    public static boolean isValid(String id) {
        return id != null && FORMAT.matcher(id).matches();
    }
}