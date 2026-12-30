namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSecretKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKey;
using PgpSecretKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKeyRing;
using PublicSubkeyPacket = Org.BouncyCastle.Bcpg.PublicSubkeyPacket;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;
using SecretSubkeyPacket = Org.BouncyCastle.Bcpg.SecretSubkeyPacket;

/*
 * Utility class for converting OpenPGP keys to external keys.
 * Some methods expect a boolean "bestEffort", whose value has the following meaning:
 * <ul>
 *     <li>true: Applications shall use a best-effort method to find the external device carrying the key.</li>
 *     <li>false: Secret key material is marked as unavailable.</li>
 * </ul>
 */
public partial class ExternalOpenPgpKeyUtils {
	private readonly OpenPgpImplementation implementation;

	public ExternalOpenPgpKeyUtils(OpenPgpImplementation implementation) {
		this.implementation = implementation;
	}

	/*
	 * Turn an {@link OpenPGPCertificate} into an external {@link OpenPGPKey} with all component keys
	 * changed into external secret keys with "best-effort" locator hint.
	 *
	 * @param certificate certificate
	 * @return external key
	 */
	public virtual OpenPgpKey FromCertificate(OpenPgpCertificate certificate) {
		return FromCertificate(certificate, true);
	}

	/*
	 * Turn an {@link OpenPGPCertificate} into an external {@link OpenPGPKey} with all component keys
	 * changed into external secret keys.
	 * If <pre>bestEffort</pre> is <pre>true</pre> all keys are marked with the best-effort locator hint.
	 * If <pre>bestEffort</pre> is <pre>false</pre> the keys are marked as unavailable.
	 *
	 * @param certificate certificate
	 * @param bestEffort best-effort if true, unavailable otherwise
	 * @return external key
	 */
	public virtual OpenPgpKey FromCertificate(OpenPgpCertificate certificate, bool bestEffort) {
		return FromCertificate(certificate, Hint(bestEffort));
	}

	/*
	 * Turn an {@link OpenPGPCertificate} into an external {@link OpenPGPKey} with all component keys
	 * changed into external secret keys.
	 * All component keys will carry the passed in <pre>locatorHint</pre>.
	 *
	 * @param certificate certificate
	 * @param locatorHint locator hint encoding
	 * @return external key
	 */
	public virtual OpenPgpKey FromCertificate(OpenPgpCertificate certificate, byte[] locatorHint) {
		List<PgpSecretKey> keys = new ArrayList<PgpSecretKey>();
		foreach (OpenPgpCertificate.OpenPgpComponentKey componentKey in certificate.GetKeys()) {
			PgpPublicKey publicKey = componentKey.GetPGPPublicKey();
			keys.Add(ToExternalKey(publicKey, locatorHint));
		}
		return new OpenPgpKey(new PgpSecretKeyRing(keys), implementation);
	}

	/*
	 * Turn an {@link OpenPGPKey} into an external {@link OpenPGPKey}, marking all component keys
	 * with the "best-effort" locator hint.
	 *
	 * @param key OpenPGP key
	 * @return external OpenPGP key
	 */
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key) {
		return ToExternalKey(key, true);
	}

	/*
	 * Turn an {@link OpenPGPKey} into an external {@link OpenPGPKey}.
	 * If <pre>bestEffort</pre> is <pre>true</pre> all keys are marked with the best-effort locator hint.
	 * If <pre>bestEffort</pre> is <pre>false</pre> the keys are marked as unavailable.
	 *
	 * @param key OpenPGP key
	 * @param bestEffort best-effort if true, unavailable otherwise
	 * @return external OpenPGP key
	 */
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key, bool bestEffort) {
		return ToExternalKey(key, Hint(bestEffort));
	}

	/*
	 * Turn an {@link OpenPGPKey} into an external {@link OpenPGPKey}.
	 * All component keys will carry the passed-in <pre>locatorHint</pre>.
	 *
	 * @param key OpenPGP key
	 * @param locatorHint locator hint encoding
	 * @return external OpenPGP key
	 */
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key, byte[] locatorHint) {
		List<OpenPgpKey.OpenPgpSecretKey> secretKeys = new ArrayList<OpenPgpKey.OpenPgpSecretKey>();
		foreach (OpenPgpKey.OpenPgpSecretKey sk in key.GetSecretKeys().Values()) {
			secretKeys.Add(new OpenPgpKey.OpenPgpSecretKey(sk.GetPublicKey(), ToExternalKey(sk.GetPGPSecretKey(), locatorHint), implementation.PbeSecretKeyDecryptorBuilderProvider()));
		}
		return new OpenPgpKey(secretKeys, implementation);
	}

	/*
	 * Turn a single {@link OpenPGPSecretKey} into an external {@link OpenPGPSecretKey}.
	 * If <pre>bestEffort</pre> is <pre>true</pre> the key is marked with the best-effort locator hint.
	 * If <pre>bestEffort</pre> is <pre>false</pre> the key is marked as unavailable.
	 *
	 * @param key secret key
	 * @param bestEffort best-effort if true, unavailable otherwise
	 * @return external secret key
	 */
	public virtual OpenPgpKey.OpenPgpSecretKey ToExternalKey(OpenPgpKey.OpenPgpSecretKey key, bool bestEffort) {
		return ToExternalKey(key, Hint(bestEffort));
	}

	/*
	 * Turn a single {@link OpenPGPSecretKey} into an external {@link OpenPGPSecretKey}.
	 * The key will carry the passed-in <pre>locatorHint</pre>.
	 *
	 * @param key secret key
	 * @param locatorHint locator hint encoding
	 * @return external secret key
	 */
	public virtual OpenPgpKey.OpenPgpSecretKey ToExternalKey(OpenPgpKey.OpenPgpSecretKey key, byte[] locatorHint) {
		PgpSecretKey externalKey = ToExternalKey(key.GetPGPSecretKey(), locatorHint);
		return new OpenPgpKey.OpenPgpSecretKey(key.GetPublicKey(), externalKey, implementation.PbeSecretKeyDecryptorBuilderProvider());
	}

	/*
	 * Turn a single component key within the passed in {@link OpenPGPKey} into an external key, marking it
	 * with a "best-effort" locator hint.
	 *
	 * @param key OpenPGP key
	 * @param componentKey identifier of the component key that shall be marked as external
	 * @return OpenPGP key with the identified component key marked as external
	 */
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key, KeyIdentifier componentKey) {
		return ToExternalKey(key, componentKey, true);
	}

	/*
	 * Turn a single component key within the passed in {@link OpenPGPKey} into an external key.
	 * If <pre>bestEffort</pre> is <pre>true</pre> the key is marked with the best-effort locator hint.
	 * If <pre>bestEffort</pre> is <pre>false</pre> the key is marked as unavailable.
	 *
	 * @param key OpenPGP key
	 * @param componentKey identifier of the component key that shall be marked as external
	 * @param bestEffort best-effort if true, unavailable otherwise
	 * @return OpenPGP key with the identified component key marked as external
	 */
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key, KeyIdentifier componentKey, bool bestEffort) {
		return ToExternalKey(key, componentKey, Hint(bestEffort));
	}

	/*
	 * Turn a single component key within the passed in {@link OpenPGPKey} into an external key.
	 * The component key will carry the passed in <pre>locatorHint</pre>.
	 *
	 * @param key OpenPGP key
	 * @param componentKey identifier of the component key that shall be marked as external
	 * @param locatorHint locator hint encoding
	 * @return OpenPGP key with the identified component key marked as external
	 */
	public virtual OpenPgpKey ToExternalKey(OpenPgpKey key, KeyIdentifier componentKey, byte[] locatorHint) {
		List<OpenPgpKey.OpenPgpSecretKey> secretKeys = new ArrayList<OpenPgpKey.OpenPgpSecretKey>();
		foreach (OpenPgpKey.OpenPgpSecretKey sk in key.GetSecretKeys().Values()) {
			if (sk.GetKeyIdentifier().MatchesExplicit(componentKey)) {
				secretKeys.Add(new OpenPgpKey.OpenPgpSecretKey(sk.GetPublicKey(), ToExternalKey(sk.GetPGPSecretKey(), locatorHint), implementation.PbeSecretKeyDecryptorBuilderProvider()));
			}
			else {
				secretKeys.Add(sk);
			}
		}
		return new OpenPgpKey(secretKeys, implementation);
	}

	/*
	 * Turn a single {@link PGPSecretKey} into an external {@link PGPSecretKey}.
	 * If <pre>bestEffort</pre> is <pre>true</pre> the key is marked with the best-effort locator hint.
	 * If <pre>bestEffort</pre> is <pre>false</pre> the key is marked as unavailable.
	 *
	 * @param secretKey secret key
	 * @param bestEffort best-effort if true, unavailable otherwise
	 * @return external secret key
	 */
	public static PgpSecretKey ToExternalKey(PgpSecretKey secretKey, bool bestEffort) {
		return ToExternalKey(secretKey, Hint(bestEffort));
	}

	/*
	 * Turn a single {@link PGPSecretKey} into an external {@link PGPSecretKey}.
	 * The key will carry the passed-in <pre>locatorHint</pre>.
	 *
	 * @param secretKey secret key
	 * @param locatorHint locator hint encoding
	 * @return external secret key
	 */
	public static PgpSecretKey ToExternalKey(PgpSecretKey secretKey, byte[] locatorHint) {
		return ToExternalKey(secretKey.PublicKey, locatorHint);
	}

	/*
	 * Turn a single {@link PGPPublicKey} into an external {@link PGPSecretKey}.
	 * If <pre>bestEffort</pre> is <pre>true</pre> the key is marked with the best-effort locator hint.
	 * If <pre>bestEffort</pre> is <pre>false</pre> the key is marked as unavailable.
	 *
	 * @param publicKey public key
	 * @param bestEffort best-effort if true, unavailable otherwise
	 * @return external secret key
	 */
	public static PgpSecretKey ToExternalKey(PgpPublicKey publicKey, bool bestEffort) {
		return ToExternalKey(publicKey, Hint(bestEffort));
	}

	/*
	 * Turn a single {@link PGPPublicKey} into an external {@link PGPSecretKey}.
	 * The key will carry the passed-in <pre>locatorHint</pre>.
	 *
	 * @param publicKey public key
	 * @param locatorHint locator hint encoding
	 * @return external secret key
	 */
	public static PgpSecretKey ToExternalKey(PgpPublicKey publicKey, byte[] locatorHint) {
		if (publicKey.IsMasterKey) {
			return new PgpSecretKey(new SecretKeyPacket(publicKey.PublicKeyPacket, locatorHint), publicKey);
		}
		else {
			return new PgpSecretKey(new SecretSubkeyPacket((PublicSubkeyPacket)publicKey.PublicKeyPacket, locatorHint), publicKey);
		}
	}

	private static byte[] Hint(bool bestEffort) {
		if (bestEffort) {
			// Best Effort
			return new byte[] { 0 };
		}
		// Unavailable
		return new byte[0];
	}
}
