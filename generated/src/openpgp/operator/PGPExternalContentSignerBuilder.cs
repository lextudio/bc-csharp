namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial interface IPgpExternalContentSignerBuilder : IPgpContentSignerBuilder {
	/*
	 * Builder a {@link PGPContentSigner} using an OpenPGP key with private key material held
	 * externally - e.g. by a smart card.
	 *
	 * @param signatureType signature type
	 * @return content signer
	 * @throws PGPException cannot sign
	 */
	IPgpContentSigner Build(int signatureType);
}
