namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using PgpKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyRing;

/// <summary>
/// Interface for selecting a subset of keys from a <see cref="PgpKeyRing"/>.
/// This is useful e.g. for selecting a signing key from an OpenPGP key, or a for selecting all
/// encryption capable subkeys of a certificate.
/// </summary>
public partial interface ISubkeySelector {
	/// <summary>
	/// Given a <see cref="PgpKeyRing"/>, select a subset of the key rings (sub-)keys and return their
	/// <see cref="KeyIdentifier">KeyIdentifiers</see>.
	/// </summary>
	/// <param name="certificate">OpenPGP key or certificate</param>
	/// <param name="policy">OpenPGP algorithm policy</param>
	/// <returns>non-null list of identifiers</returns>
	List<OpenPgpCertificate.OpenPgpComponentKey> Select(OpenPgpCertificate certificate, IOpenPgpPolicy policy);
}

public sealed class ISubkeySelectorLambda(System.Func<OpenPgpCertificate, IOpenPgpPolicy, List<OpenPgpCertificate.OpenPgpComponentKey>> body) : ISubkeySelector {
	public List<OpenPgpCertificate.OpenPgpComponentKey> Select(OpenPgpCertificate a0, IOpenPgpPolicy a1) {
		return body(a0, a1);
	}
}
