namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// Base class for an ECDH Public Key.
/// This type is for use with <see cref="IPublicKeyAlgorithmTags.Ecdh"/>.
/// The specific curve is identified by providing an OID.
/// Regarding X25519, X448, consider the following:
/// Modern implementations use dedicated key types <see cref="X25519PublicBcpgKey"/>, <see cref="X448PublicBcpgKey"/> along with
/// dedicated algorithm tags <see cref="IPublicKeyAlgorithmTags.X25519"/>, <see cref="IPublicKeyAlgorithmTags.X448"/>.
/// If you want to be compatible with legacy applications however, you should use this class instead.
/// Note though, that for v6 keys, <see cref="X25519PublicBcpgKey"/> or <see cref="X448PublicBcpgKey"/> MUST be used for X25519, X448.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-algorithm-specific-part-for-ecd"/>
public partial class ECDHPublicBcpgKey : ECPublicBcpgKey {
	private byte reserved;

	private byte hashFunctionId;

	private byte symAlgorithmId;

	/// <param name="in">the stream to read the packet from.</param>
	public ECDHPublicBcpgKey(BcpgInputStream @in) : base(@in) {
		int length = @in.Read();
		if (length != 3) {
			throw new MalformedPacketException("KDF parameters size of 3 expected.");
		}
		byte[] kdfParameters = new byte[length];
		@in.ReadFully(kdfParameters);
		reserved = kdfParameters[0];
		hashFunctionId = kdfParameters[1];
		symAlgorithmId = kdfParameters[2];
		VerifyHashAlgorithm();
		VerifySymmetricKeyAlgorithm();
	}

	public ECDHPublicBcpgKey(DerObjectIdentifier oid, ECPoint point, global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag symmetricKeyAlgorithm) : base(oid, point) {
		int hashAlgorithm_ = ((int)hashAlgorithm);
		int symmetricKeyAlgorithm_ = ((int)symmetricKeyAlgorithm);
		reserved = 1;
		hashFunctionId = (byte)hashAlgorithm_;
		symAlgorithmId = (byte)symmetricKeyAlgorithm_;
		VerifyHashAlgorithm();
		VerifySymmetricKeyAlgorithm();
	}

	public ECDHPublicBcpgKey(DerObjectIdentifier oid, BigInteger point, global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag symmetricKeyAlgorithm) : base(oid, point) {
		int hashAlgorithm_ = ((int)hashAlgorithm);
		int symmetricKeyAlgorithm_ = ((int)symmetricKeyAlgorithm);
		reserved = 1;
		hashFunctionId = (byte)hashAlgorithm_;
		symAlgorithmId = (byte)symmetricKeyAlgorithm_;
		VerifyHashAlgorithm();
		VerifySymmetricKeyAlgorithm();
	}

	public virtual byte Reserved {
		get {
			return reserved;
		}
	}

	public virtual byte HashAlgorithm {
		get {
			return hashFunctionId;
		}
	}

	public virtual byte SymmetricKeyAlgorithm {
		get {
			return symAlgorithmId;
		}
	}

	public override void Encode(BcpgOutputStream @out) {
		base.Encode(@out);
		@out.Write(0x3);
		@out.Write((sbyte)reserved);
		@out.Write((sbyte)hashFunctionId);
		@out.Write((sbyte)symAlgorithmId);
	}

	private void VerifyHashAlgorithm() {
		switch (hashFunctionId) {
		case unchecked((byte)(IHashAlgorithmTags.Sha256)):
		case unchecked((byte)(IHashAlgorithmTags.Sha384)):
		case unchecked((byte)(IHashAlgorithmTags.Sha512)):
			break;
		default:
			throw new System.InvalidOperationException("Hash algorithm must be SHA-256 or stronger.");
		}
	}

	private void VerifySymmetricKeyAlgorithm() {
		switch (symAlgorithmId) {
		case unchecked((byte)(ISymmetricKeyAlgorithmTags.Aes128)):
		case unchecked((byte)(ISymmetricKeyAlgorithmTags.Aes192)):
		case unchecked((byte)(ISymmetricKeyAlgorithmTags.Aes256)):
			break;
		case unchecked((byte)(ISymmetricKeyAlgorithmTags.Camellia128)):
		case unchecked((byte)(ISymmetricKeyAlgorithmTags.Camellia192)):
		case unchecked((byte)(ISymmetricKeyAlgorithmTags.Camellia256)):
			//RFC 5581 s3: Camellia may be used in any place in OpenPGP where a symmetric cipher
			//   is usable, and it is subject to the same usage requirements
			break;
		default:
			throw new System.InvalidOperationException("Symmetric key algorithm must be AES-128 or stronger.");
		}
	}
}
