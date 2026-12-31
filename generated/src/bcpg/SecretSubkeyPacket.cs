namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>basic packet for a PGP secret key</summary>
public partial class SecretSubkeyPacket : SecretKeyPacket {
	/// <summary>Parse a secret subkey packet from an input stream.</summary>
	/// <param name="in">input stream</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	internal SecretSubkeyPacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal SecretSubkeyPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.SecretSubkey, @in, newPacketFormat) {
	}

	/// <summary>Create a SecretSubkeyPacket which has external private key material.</summary>
	/// <seealso href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/"/>
	/// <param name="publicKeyPacket">public key material</param>
	/// <param name="locatorHints">optional external key locator hints</param>
	public SecretSubkeyPacket(PublicSubkeyPacket publicKeyPacket, byte[] locatorHints) : base(IPacketTags.SecretSubkey, publicKeyPacket, locatorHints) {
	}

	/// <summary>
	/// Create a secret subkey packet.
	/// If the encryption algorithm is NOT <see cref="ISymmetricKeyAlgorithmTags.Null"/>,
	/// the <see cref="SecretKeyPacket.UsageSha1"/> will be used as S2K usage, otherwise the key will be
	/// unencrypted (<see cref="SecretKeyPacket.UsageNone"/>).
	/// </summary>
	/// <param name="pubKeyPacket">public subkey packet</param>
	/// <param name="encAlgorithm">encryption algorithm</param>
	/// <param name="s2k">s2k identifier</param>
	/// <param name="iv">optional iv for the encryption algorithm</param>
	/// <param name="secKeyData">secret key data</param>
	public SecretSubkeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] iv, byte[] secKeyData) : base(IPacketTags.SecretSubkey, pubKeyPacket, ((int)encAlgorithm), s2k, iv, secKeyData) {
		int encAlgorithm_ = ((int)encAlgorithm);
	}

	/// <summary>Create a secret subkey packet.</summary>
	/// <param name="pubKeyPacket">public subkey packet</param>
	/// <param name="encAlgorithm">encryption algorithm</param>
	/// <param name="s2kUsage">s2k usage</param>
	/// <param name="s2k">s2k identifier</param>
	/// <param name="iv">optional iv for the encryption algorithm</param>
	/// <param name="secKeyData">secret key data</param>
	public SecretSubkeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, int s2kUsage, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] iv, byte[] secKeyData) : this(pubKeyPacket, (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(((int)encAlgorithm)), (global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(0), s2kUsage, s2k, iv, secKeyData) {
		int encAlgorithm_ = ((int)encAlgorithm);
	}

	/// <summary>Create a secret subkey packet.</summary>
	/// <param name="pubKeyPacket">public subkey packet</param>
	/// <param name="encAlgorithm">encryption algorithm</param>
	/// <param name="aeadAlgorithm">aead algorithm</param>
	/// <param name="s2kUsage">s2k usage</param>
	/// <param name="s2K">s2k identifier</param>
	/// <param name="iv">optional iv for the AEAD algorithm or encryption algorithm</param>
	/// <param name="secKeyData">secret key data</param>
	public SecretSubkeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithm, int s2kUsage, global::Org.BouncyCastle.Bcpg.S2k s2K, byte[] iv, byte[] secKeyData) : base(IPacketTags.SecretSubkey, pubKeyPacket, ((int)encAlgorithm), ((int)aeadAlgorithm), s2kUsage, s2K, iv, secKeyData) {
		int encAlgorithm_ = ((int)encAlgorithm);
		int aeadAlgorithm_ = ((int)aeadAlgorithm);
	}
}
