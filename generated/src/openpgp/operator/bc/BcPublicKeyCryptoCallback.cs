namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AbstractPublicKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.AbstractPublicKeyDataDecryptorFactory;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;

/// <summary>
/// Callback isolating the raw public-key operations performed while recovering an OpenPGP session key.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="BcPublicKeyDataDecryptorFactory"/> performs all packet parsing, length checking and KDF/key-unwrap
/// work itself and delegates only the private-key operation - an RSA or ElGamal decryption, an
/// ECDH / X25519 / X448 agreement, or an ML-KEM decapsulation - to an instance of this class. A subclass may
/// therefore route that one operation to a hardware device (a smart card or HSM) without reimplementing any
/// of the session-key recovery logic.
/// </para><para>
/// For the RFC 9980 ML-KEM + ECDH composites the factory makes two calls: <see cref="BcPublicKeyCryptoCallback.Decrypt"/>
/// with <see cref="IPublicKeyAlgorithmTags.X25519"/> or <see cref="IPublicKeyAlgorithmTags.X448"/>
/// and the sender's ephemeral public key, returning the ECDH key share, and <see cref="BcPublicKeyCryptoCallback.Decrypt"/>
/// with the composite algorithm ID and the ML-KEM ciphertext as the single element of the array, returning
/// the ML-KEM key share. See <c>org.bouncycastle.openpgp.api.operator.bc.BcExternalPublicKeyDataDecryptorFactory</c>
/// for the externally-backed-key base class built on this seam.
/// </para><para>
/// This is the lightweight (<c>.bc</c>) binding: keys are passed as
/// <see cref="AsymmetricKeyParameter"/>. It deliberately lives in the <c>.bc</c> subpackage rather than
/// alongside <see cref="AbstractPublicKeyDataDecryptorFactory"/>, because the
/// top-level <c>operator</c> package is JCA-free and lightweight-crypto-free.</para>
/// </remarks>
public abstract partial class BcPublicKeyCryptoCallback {
	public abstract byte[] Decrypt(int keyAlgorithm, byte[][] pEnc);

	public abstract byte[] Decrypt(int keyAlgorithm, AsymmetricKeyParameter peerKey);
}
