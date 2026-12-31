namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial interface IPgpExternalContentSignerBuilder : IPgpContentSignerBuilder {
	/// <summary>
	/// Builder a <see cref="IPgpContentSigner"/> using an OpenPGP key with private key material held
	/// externally - e.g. by a smart card.
	/// </summary>
	/// <param name="signatureType">signature type</param>
	/// <returns>content signer</returns>
	/// <exception cref="PgpException">cannot sign</exception>
	IPgpContentSigner Build(int signatureType);
}
