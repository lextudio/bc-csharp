namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;

/*
 * Interface for selecting a subset of keys from a {@link PGPKeyRing}.
 * This is useful e.g. for selecting a signing key from an OpenPGP key, or a for selecting all
 * encryption capable subkeys of a certificate.
 */
public partial interface ISubkeySelector {
	/*
	 * Given a {@link PGPKeyRing}, select a subset of the key rings (sub-)keys and return their
	 * {@link KeyIdentifier KeyIdentifiers}.
	 *
	 * @param certificate OpenPGP key or certificate
	 * @param policy      OpenPGP algorithm policy
	 * @return non-null list of identifiers
	 */
	List<OpenPgpCertificate.OpenPgpComponentKey> Select(OpenPgpCertificate certificate, IOpenPgpPolicy policy);
}

public sealed class ISubkeySelectorLambda(System.Func<OpenPgpCertificate, IOpenPgpPolicy, List<OpenPgpCertificate.OpenPgpComponentKey>> body) : ISubkeySelector {
	public List<OpenPgpCertificate.OpenPgpComponentKey> Select(OpenPgpCertificate a0, IOpenPgpPolicy a1) {
		return body(a0, a1);
	}
}
