namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// A data encryptor, using AEAD.
/// There are two different flavours of AEAD encryption used with OpenPGP.
/// LibrePGP (v5) AEAD is slightly different from RFC9580 (v6) AEAD.
/// <see cref="IPgpaeadDataEncryptor"/> instances are generally not constructed directly, but obtained from a
/// <see cref="IPgpDataEncryptorBuilder"/>.
/// </summary>
public partial interface IPgpaeadDataEncryptor : IPgpDataEncryptor {
	int AEADAlgorithm { get; }

	int ChunkSize { get; }

	byte[] IV { get; }
}
