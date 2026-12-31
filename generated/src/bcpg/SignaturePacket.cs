namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IssuerFingerprint = Org.BouncyCastle.Bcpg.Sig.IssuerFingerprint;
using IssuerKeyId = Org.BouncyCastle.Bcpg.Sig.IssuerKeyId;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SignatureCreationTime = Org.BouncyCastle.Bcpg.Sig.SignatureCreationTime;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/// <summary>generic signature packet</summary>
public partial class SignaturePacket : ContainedPacket, IPublicKeyAlgorithmTags {
	public const int MaxSubpacketLen = 2 * 1024 * 1024;

	// 2mb, allows for embedded McEliece keys for example.
	public const int Version2 = 2;

	public const int Version3 = 3;

	public const int Version4 = 4;

	// https://datatracker.ietf.org/doc/rfc4880/
	public const int Version5 = 5;

	// https://datatracker.ietf.org/doc/draft-koch-librepgp/
	public const int Version6 = 6;

	// https://www.rfc-editor.org/rfc/rfc9580.html
	private int version;

	private int signatureType;

	private long creationTime;

	// millis
	private long keyID;

	private int keyAlgorithm;

	private int hashAlgorithm;

	private MPInteger[] signature;

	private byte[] fingerPrint;

	private SignatureSubpacket[] hashedData;

	private SignatureSubpacket[] unhashedData;

	private byte[] signatureEncoding;

	private byte[] salt;

	// v6 only
	internal SignaturePacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal SignaturePacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.SIGNATURE, newPacketFormat) {
		version = @in.Read();
		switch (version) {
		case Version2:
		case Version3:
			ParseV2_V3(@in);
			break;
		case Version4:
		case Version5:
			ParseV4_V5(@in);
			break;
		case Version6:
			ParseV6(@in);
			break;
		default:
			Streams.Drain(@in);
			throw new UnsupportedPacketVersionException("unsupported version: " + version);
		}
	}

	/// <summary>Generate a version 4 signature packet.</summary>
	public SignaturePacket(int signatureType, long keyID, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm, SignatureSubpacket[] hashedData, SignatureSubpacket[] unhashedData, byte[] fingerPrint, MPInteger[] signature) : this(4, signatureType, keyID, (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(((int)keyAlgorithm)), (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)hashAlgorithm)), hashedData, unhashedData, fingerPrint, signature) {
		int keyAlgorithm_ = ((int)keyAlgorithm);
		int hashAlgorithm_ = ((int)hashAlgorithm);
	}

	/// <summary>Generate a version 2/3 signature packet.</summary>
	public SignaturePacket(int version, int signatureType, long keyID, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm, long creationTime, byte[] fingerPrint, MPInteger[] signature) : this(version, signatureType, keyID, (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(((int)keyAlgorithm)), (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)hashAlgorithm)), null, null, fingerPrint, signature) {
		int keyAlgorithm_ = ((int)keyAlgorithm);
		int hashAlgorithm_ = ((int)hashAlgorithm);
		this.creationTime = creationTime;
	}

	public SignaturePacket(int version, int signatureType, long keyID, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm, SignatureSubpacket[] hashedData, SignatureSubpacket[] unhashedData, byte[] fingerPrint, MPInteger[] signature) : this(version, false, signatureType, keyID, (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(((int)keyAlgorithm)), (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)hashAlgorithm)), hashedData, unhashedData, fingerPrint, signature) {
		int keyAlgorithm_ = ((int)keyAlgorithm);
		int hashAlgorithm_ = ((int)hashAlgorithm);
	}

	public SignaturePacket(int version, bool hasNewPacketFormat, int signatureType, long keyID, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm, SignatureSubpacket[] hashedData, SignatureSubpacket[] unhashedData, byte[] fingerPrint, MPInteger[] signature) : base(IPacketTags.SIGNATURE, hasNewPacketFormat) {
		int keyAlgorithm_ = ((int)keyAlgorithm);
		int hashAlgorithm_ = ((int)hashAlgorithm);
		this.version = version;
		this.signatureType = signatureType;
		this.keyID = keyID;
		this.keyAlgorithm = keyAlgorithm_;
		this.hashAlgorithm = hashAlgorithm_;
		this.hashedData = hashedData;
		this.unhashedData = unhashedData;
		this.fingerPrint = fingerPrint;
		this.signature = signature;
		if (hashedData != null) {
			SetCreationTime();
		}
	}

	public SignaturePacket(int version, int signatureType, long keyID, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm, SignatureSubpacket[] hashedData, SignatureSubpacket[] unhashedData, byte[] fingerPrint, byte[] signatureEncoding, byte[] salt) : base(IPacketTags.SIGNATURE, true) {
		int keyAlgorithm_ = ((int)keyAlgorithm);
		int hashAlgorithm_ = ((int)hashAlgorithm);
		this.version = version;
		this.signatureType = signatureType;
		this.keyID = keyID;
		this.keyAlgorithm = keyAlgorithm_;
		this.hashAlgorithm = hashAlgorithm_;
		this.hashedData = hashedData;
		this.unhashedData = unhashedData;
		this.fingerPrint = fingerPrint;
		this.signatureEncoding = Arrays.Clone(signatureEncoding);
		this.salt = Arrays.Clone(salt);
		if (hashedData != null) {
			SetCreationTime();
		}
	}

	public SignaturePacket(int version, int signatureType, long keyID, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag keyAlgorithm, global::Org.BouncyCastle.Bcpg.HashAlgorithmTag hashAlgorithm, SignatureSubpacket[] hashedData, SignatureSubpacket[] unhashedData, byte[] fingerPrint, MPInteger[] signature, byte[] salt) : base(IPacketTags.SIGNATURE, true) {
		int keyAlgorithm_ = ((int)keyAlgorithm);
		int hashAlgorithm_ = ((int)hashAlgorithm);
		this.version = version;
		this.signatureType = signatureType;
		this.keyID = keyID;
		this.keyAlgorithm = keyAlgorithm_;
		this.hashAlgorithm = hashAlgorithm_;
		this.hashedData = hashedData;
		this.unhashedData = unhashedData;
		this.fingerPrint = fingerPrint;
		this.signature = signature;
		this.salt = Arrays.Clone(salt);
		if (hashedData != null) {
			SetCreationTime();
		}
	}

	/// <summary>Parse a version 2 or version 3 signature.</summary>
	/// <param name="in">input stream which already skipped over the version number</param>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc4880.html#section-5.2.2"/>
	/// <remarks>Throws <c>IOException</c> if the packet is malformed</remarks>
	private void ParseV2_V3(BcpgInputStream @in) {
		int l = @in.Read();
		// length l MUST be 5
		signatureType = @in.Read();
		creationTime = StreamUtilities.ReadTime(@in);
		keyID = StreamUtilities.ReadKeyID(@in);
		keyAlgorithm = @in.Read();
		hashAlgorithm = @in.Read();
		// left 16 bits of the signed hash value
		fingerPrint = new byte[2];
		@in.ReadFully(fingerPrint);
		ParseSignature(@in);
	}

	/// <summary>
	/// Parse a version 4 or version 5 signature.
	/// The difference between version 4 and 5 is that a version 5 signature contains additional metadata.
	/// </summary>
	/// <param name="in">input stream which already skipped over the version number</param>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc4880.html#section-5.2.3"/>
	/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-00.html#name-version-4-and-5-signature-p"/>
	/// <remarks>Throws <c>IOException</c> if the packet is malformed</remarks>
	private void ParseV4_V5(BcpgInputStream @in) {
		signatureType = @in.Read();
		keyAlgorithm = @in.Read();
		hashAlgorithm = @in.Read();
		ParseSubpackets(@in);
		// left 16 bits of the signed hash value
		fingerPrint = new byte[2];
		@in.ReadFully(fingerPrint);
		ParseSignature(@in);
	}

	/// <summary>
	/// Parse a version 6 signature.
	/// Version 6 signatures do use 4 octet subpacket area length descriptors and contain an additional salt value
	/// (which may or may not be of size 0, LibrePGP and OpenPGP are in disagreement here).
	/// </summary>
	/// <param name="in">input stream which already skipped over the version number</param>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-4-and-6-signature-p"/>
	/// <remarks>Throws <c>IOException</c> if the packet is malformed</remarks>
	private void ParseV6(BcpgInputStream @in) {
		signatureType = @in.Read();
		keyAlgorithm = @in.Read();
		hashAlgorithm = @in.Read();
		ParseSubpackets(@in);
		// left 16 bits of the signed hash value
		fingerPrint = new byte[2];
		@in.ReadFully(fingerPrint);
		int saltSize = @in.Read();
		if (saltSize < 0) {
			throw new MalformedPacketException("Negative salt size.");
		}
		salt = new byte[saltSize];
		@in.ReadFully(salt);
		ParseSignature(@in);
	}

	/// <summary>
	/// Parse the hashed and unhashed signature subpacket areas of the signature.
	/// Version 4 and 5 signature encode the area length using 2 octets, while version 6 uses 4 octet lengths instead.
	/// </summary>
	/// <param name="in">input stream which skipped to after the hash algorithm octet</param>
	/// <remarks>Throws <c>IOException</c> if the packet is malformed</remarks>
	private void ParseSubpackets(BcpgInputStream @in) {
		Vector<SignatureSubpacket> vec = ReadSignatureSubpacketVector(@in);
		hashedData = new SignatureSubpacket[vec.Size()];
		for (int i = 0; i != hashedData.Length; i++) {
			SignatureSubpacket p = (SignatureSubpacket)vec.ElementAt(i);
			if (p is IssuerKeyId) {
				keyID = ParseKeyIdOrThrow((IssuerKeyId)p);
			}
			else if (p is SignatureCreationTime) {
				creationTime = ParseCreationTimeOrThrow((SignatureCreationTime)p);
			}
			hashedData[i] = p;
		}
		vec = ReadSignatureSubpacketVector(@in);
		unhashedData = new SignatureSubpacket[vec.Size()];
		for (int i = 0; i != unhashedData.Length; i++) {
			SignatureSubpacket p = (SignatureSubpacket)vec.ElementAt(i);
			if (p is IssuerKeyId) {
				keyID = ParseKeyIdOrThrow((IssuerKeyId)p);
			}
			unhashedData[i] = p;
		}
		SetIssuerKeyId();
		SetCreationTime();
	}

	private long ParseKeyIdOrThrow(IssuerKeyId keyID) {
		try {
			return keyID.KeyId;
		}
		catch (System.ArgumentException e) {
			throw new MalformedPacketException("Malformed IssuerKeyID subpacket.", e);
		}
	}

	private long ParseKeyIdOrThrow(IssuerFingerprint fingerprint) {
		try {
			return fingerprint.KeyID;
		}
		catch (System.ArgumentException e) {
			throw new MalformedPacketException("Malformed IssuerFingerprint subpacket.", e);
		}
	}

	private long ParseCreationTimeOrThrow(SignatureCreationTime creationTime) {
		try {
			return Org.BouncyCastle.Sharpen.NetTypes.ToDate(creationTime.Time).GetTime();
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new MalformedPacketException("Malformed SignatureCreationTime subpacket.", e);
		}
	}

	private Vector<SignatureSubpacket> ReadSignatureSubpacketVector(BcpgInputStream @in) {
		int hashedLength;
		if (version == 6) {
			hashedLength = StreamUtilities.Read4OctetLength(@in);
		}
		else {
			hashedLength = StreamUtilities.Read2OctetLength(@in);
		}
		if (hashedLength < 0) {
			throw new MalformedPacketException("Signature subpackets encoding length cannot be negative.");
		}
		if (hashedLength > MaxSubpacketLen) {
			throw new MalformedPacketException("Signature subpackets encoding length (" + hashedLength + ") exceeds max limit (" + MaxSubpacketLen + ")");
		}
		byte[] hashed = new byte[hashedLength];
		@in.ReadFully(hashed);
		//
		// read the signature sub packet data.
		//
		SignatureSubpacket sub;
		SignatureSubpacketInputStream sIn = new SignatureSubpacketInputStream(new ByteArrayInputStream(hashed));
		Vector<SignatureSubpacket> vec = new Vector<SignatureSubpacket>();
		while ((sub = sIn.ReadPacket()) != null) {
			vec.AddElement(sub);
		}
		return vec;
	}

	/// <summary>
	/// Parse the algorithm-specific signature encoding.
	/// Ed25519 and Ed448, as well as the RFC 9980 ML-DSA + EdDSA composites and SLH-DSA, do not populate the
	/// signature MPInteger field, but instead read the raw signature to signatureEncoding directly.
	/// </summary>
	/// <param name="in">input stream which skipped the head of the signature</param>
	/// <remarks>Throws <c>IOException</c> if the packet is malformed</remarks>
	private void ParseSignature(BcpgInputStream @in) {
		switch (keyAlgorithm) {
		case IPublicKeyAlgorithmTags.RsaGeneral:
		case IPublicKeyAlgorithmTags.RsaSign:
			MPInteger v = new MPInteger(@in);
			signature = new MPInteger[1];
			signature[0] = v;
			break;
		case IPublicKeyAlgorithmTags.Dsa:
		case IPublicKeyAlgorithmTags.ElgamalEncrypt:
		// yep, this really does happen sometimes.
		case IPublicKeyAlgorithmTags.ElgamalGeneral:
			MPInteger r = new MPInteger(@in);
			MPInteger s = new MPInteger(@in);
			signature = new MPInteger[2];
			signature[0] = r;
			signature[1] = s;
			break;
		case IPublicKeyAlgorithmTags.Ed448:
			signatureEncoding = new byte[global::Org.BouncyCastle.Math.EC.Rfc8032.Ed448.SignatureSize];
			@in.ReadFully(signatureEncoding);
			break;
		case IPublicKeyAlgorithmTags.Ed25519:
			signatureEncoding = new byte[global::Org.BouncyCastle.Math.EC.Rfc8032.Ed25519.SignatureSize];
			@in.ReadFully(signatureEncoding);
			break;
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			// RFC 9980 sec. 5.3.1: the EdDSA signature followed by the ML-DSA signature, both fixed length
			signatureEncoding = new byte[MLDsaCompositePublicBcpgKey.GetSignatureLength(keyAlgorithm)];
			@in.ReadFully(signatureEncoding);
			break;
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
			// RFC 9980 sec. 6.2.1: the fixed length SLH-DSA signature
			signatureEncoding = new byte[SlhDsaPublicBcpgKey.GetSignatureLength(keyAlgorithm)];
			@in.ReadFully(signatureEncoding);
			break;
		case IPublicKeyAlgorithmTags.Ecdsa:
		case IPublicKeyAlgorithmTags.EddsaLegacy:
			MPInteger ecR = new MPInteger(@in);
			MPInteger ecS = new MPInteger(@in);
			signature = new MPInteger[2];
			signature[0] = ecR;
			signature[1] = ecS;
			break;
		default:
			if (keyAlgorithm >= IPublicKeyAlgorithmTags.EXPERIMENTAL_1 && keyAlgorithm <= IPublicKeyAlgorithmTags.Experimental11) {
				signature = null;
				signatureEncoding = Streams.ReadAll(@in);
			}
			else {
				throw new System.IO.IOException("unknown signature key algorithm: " + keyAlgorithm);
			}
			break;
		}
	}

	public static SignaturePacket CopyOfWith(SignaturePacket packet, SignatureSubpacket[] unhashedSubpackets) {
		if (packet.Version == Version6) {
			return new SignaturePacket(packet.Version, packet.SignatureType, packet.KeyId, (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(((int)packet.KeyAlgorithm)), (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)packet.HashAlgorithm)), packet.HashedSubPackets, unhashedSubpackets, packet.GetFingerprint(), packet.SignatureBytes, packet.GetSalt());
		}
		else {
			SignaturePacket copy = new SignaturePacket(packet.Version, packet.HasNewPacketFormat, packet.SignatureType, packet.KeyId, (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(((int)packet.KeyAlgorithm)), (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(((int)packet.HashAlgorithm)), packet.HashedSubPackets, unhashedSubpackets, packet.GetFingerprint(), packet.GetSignature());
			// a version 4 signature by e.g. Ed25519 carries its value as a native encoding, not as MPIs
			copy.signatureEncoding = Arrays.Clone(packet.signatureEncoding);
			return copy;
		}
	}

	/// <summary>get the version number</summary>
	public virtual int Version {
		get {
			return version;
		}
	}

	/// <summary>return the signature type.</summary>
	public virtual int SignatureType {
		get {
			return signatureType;
		}
	}

	/// <summary>return the keyID</summary>
	/// <returns>the keyID that created the signature.</returns>
	public virtual long KeyId {
		get {
			return keyID;
		}
	}

	/// <summary>Return the signature's fingerprint.</summary>
	/// <returns>fingerprint (digest prefix) of the signature</returns>
	public virtual byte[] GetFingerprint() {
		return Arrays.Clone(fingerPrint);
	}

	/// <summary>
	/// Return the signature's salt.
	/// Only for v6 signatures.
	/// </summary>
	/// <returns>salt</returns>
	public virtual byte[] GetSalt() {
		return salt;
	}

	/// <summary>
	/// return the signature trailer that must be included with the data
	/// to reconstruct the signature
	/// </summary>
	/// <value>byte[]</value>
	public virtual byte[] SignatureTrailer {
		get {
			byte[] trailer = null;
			if (version == Version3 || version == Version2) {
				trailer = new byte[5];
				long time = creationTime / 1000;
				trailer[0] = (byte)signatureType;
				Pack.IntToBigEndian((int)time, trailer, 1);
			}
			else if (version == Version4 || version == Version5 || version == Version6) {
				ByteArrayOutputStream sOut = new ByteArrayOutputStream();
				SignatureSubpacket[] hashed = this.HashedSubPackets;
				try {
					sOut.Write((sbyte)((byte)this.Version));
					sOut.Write((sbyte)((byte)this.SignatureType));
					sOut.Write((sbyte)((byte)((int)this.KeyAlgorithm)));
					sOut.Write((sbyte)((byte)((int)this.HashAlgorithm)));
					ByteArrayOutputStream hOut = new ByteArrayOutputStream();
					for (int i = 0; i != hashed.Length; i++) {
						hashed[i].Encode(hOut);
					}
					byte[] data = hOut.ToByteArray();
					if (version != Version6) {
						StreamUtilities.Write2OctetLength(sOut, data.Length);
					}
					else {
						StreamUtilities.Write4OctetLength(sOut, data.Length);
					}
					sOut.Write(data);
					byte[] hData = sOut.ToByteArray();
					sOut.Write((sbyte)((byte)this.Version));
					sOut.Write(unchecked((sbyte)(unchecked((byte)(0xff)))));
					if (version == Version5) {
						StreamUtilities.Write8OctetLength(sOut, hData.Length);
					}
					else {
						StreamUtilities.Write4OctetLength(sOut, hData.Length);
					}
				}
				catch (System.IO.IOException e) {
					throw new Org.BouncyCastle.Sharpen.RuntimeException("exception generating trailer: " + Strings.Of(e));
				}
				trailer = sOut.ToByteArray();
			}
			return trailer;
		}
	}

	/// <summary>return the encryption algorithm tag</summary>
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag KeyAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(keyAlgorithm);
		}
	}

	/// <summary>return the hashAlgorithm tag</summary>
	public virtual global::Org.BouncyCastle.Bcpg.HashAlgorithmTag HashAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(hashAlgorithm);
		}
	}

	/// <summary>
	/// return the signature as a set of integers - note this is normalised to be the
	/// ASN.1 encoding of what appears in the signature packet.
	/// Note, that Ed25519 and Ed448 returns null, as the raw signature is stored in signatureEncoding only.
	/// For those, use <see cref="SignaturePacket.SignatureBytes"/> instead.
	/// </summary>
	public virtual MPInteger[] GetSignature() {
		return signature;
	}

	/// <summary>Return the byte encoding of the signature section.</summary>
	/// <value>uninterpreted signature bytes.</value>
	public virtual byte[] SignatureBytes {
		get {
			if (signatureEncoding != null) {
				return Arrays.Clone(signatureEncoding);
			}
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			try {
				BcpgOutputStream bcOut = new BcpgOutputStream(bOut);
				for (int i = 0; i != signature.Length; i++) {
					bcOut.WriteObject(signature[i]);
				}
				bcOut.Close();
			}
			catch (System.IO.IOException e) {
				throw new Org.BouncyCastle.Sharpen.RuntimeException("internal error: " + Strings.Of(e));
			}
			return bOut.ToByteArray();
		}
	}

	public virtual SignatureSubpacket[] HashedSubPackets {
		get {
			return hashedData;
		}
	}

	public virtual SignatureSubpacket[] UnhashedSubPackets {
		get {
			return unhashedData;
		}
	}

	/// <summary>Return the creation time of the signature in milli-seconds.</summary>
	/// <returns>the creation time in millis</returns>
	public virtual long CreationTime {
		get {
			return creationTime;
		}
	}

	public override void Encode(BcpgOutputStream @out) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut);
		pOut.Write(version);
		if (version == Version3 || version == Version2) {
			pOut.Write(5);
			// the length of the next block
			pOut.Write(signatureType);
			StreamUtilities.WriteTime(pOut, creationTime);
			StreamUtilities.WriteKeyID(pOut, keyID);
			pOut.Write(keyAlgorithm);
			pOut.Write(hashAlgorithm);
		}
		else if (version == Version4 || version == Version5 || version == Version6) {
			pOut.Write(signatureType);
			pOut.Write(keyAlgorithm);
			pOut.Write(hashAlgorithm);
			ByteArrayOutputStream sOut = new ByteArrayOutputStream();
			WriteSignatureSubpacketArray(sOut, pOut, hashedData);
			sOut.Reset();
			WriteSignatureSubpacketArray(sOut, pOut, unhashedData);
		}
		else {
			throw new System.IO.IOException("unknown version: " + version);
		}
		pOut.Write(fingerPrint);
		if (version == Version6) {
			pOut.Write(salt.Length);
			pOut.Write(salt);
		}
		if (signature != null) {
			for (int i = 0; i != signature.Length; i++) {
				pOut.WriteObject(signature[i]);
			}
		}
		else {
			pOut.Write(signatureEncoding);
		}
		pOut.Close();
		@out.WritePacket(HasNewPacketFormat, IPacketTags.SIGNATURE, bOut.ToByteArray());
	}

	private void WriteSignatureSubpacketArray(ByteArrayOutputStream sOut, BcpgOutputStream pOut, SignatureSubpacket[] array) {
		for (int i = 0; i != array.Length; i++) {
			array[i].Encode(sOut);
		}
		byte[] data = sOut.ToByteArray();
		if (version == Version6) {
			StreamUtilities.Write4OctetLength(pOut, data.Length);
		}
		else {
			StreamUtilities.Write2OctetLength(pOut, data.Length);
		}
		pOut.Write(data);
	}

	private void SetCreationTime() {
		for (int i = 0; i != hashedData.Length; i++) {
			if (hashedData[i] is SignatureCreationTime) {
				creationTime = Org.BouncyCastle.Sharpen.NetTypes.ToDate(((SignatureCreationTime)hashedData[i]).Time).GetTime();
				break;
			}
		}
	}

	/// <summary>
	/// Iterate over the hashed and unhashed signature subpackets to identify either a <see cref="IssuerKeyId"/> or
	/// <see cref="IssuerFingerprint"/> subpacket to derive the issuer key-ID from.
	/// The issuer <see cref="IssuerKeyId"/> and <see cref="IssuerFingerprint"/> subpacket information is "self-authenticating",
	/// as its authenticity can be verified by checking the signature with the corresponding key.
	/// Therefore, we can also check the unhashed signature subpacket area.
	/// </summary>
	private void SetIssuerKeyId() {
		if (keyID != 0L) {
			return;
		}
		for (int idx = 0; idx != hashedData.Length; idx++) {
			SignatureSubpacket p = hashedData[idx];
			if (p is IssuerKeyId) {
				keyID = ParseKeyIdOrThrow((IssuerKeyId)p);
				return;
			}
			if (p is IssuerFingerprint) {
				keyID = ParseKeyIdOrThrow((IssuerFingerprint)p);
				return;
			}
		}
		for (int idx = 0; idx != unhashedData.Length; idx++) {
			SignatureSubpacket p = unhashedData[idx];
			if (p is IssuerKeyId) {
				keyID = ParseKeyIdOrThrow((IssuerKeyId)p);
				return;
			}
			if (p is IssuerFingerprint) {
				keyID = ParseKeyIdOrThrow((IssuerFingerprint)p);
				return;
			}
		}
	}

	public static SignaturePacket FromByteArray(byte[] data) {
		BcpgInputStream @in = new BcpgInputStream(new ByteArrayInputStream(data));
		return new SignaturePacket(@in);
	}
}
