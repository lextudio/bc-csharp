namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;

public partial class ExtendedPgpSecretKey : PgpSecretKey {
	private readonly List<PgpExtendedKeyHeader> headers;

	private readonly List<PgpExtendedKeyAttribute> attributes;

	public ExtendedPgpSecretKey(List<PgpExtendedKeyHeader> headerList, List<PgpExtendedKeyAttribute> attributes, SecretKeyPacket secret, PgpPublicKey pub) : base(secret, pub) {
		headers = Collections.UnmodifiableList(headerList);
		this.attributes = Collections.UnmodifiableList(attributes);
	}

	internal ExtendedPgpSecretKey(List<PgpExtendedKeyHeader> headerList, List<PgpExtendedKeyAttribute> attributes, PgpPrivateKey privKey, PgpPublicKey pubKey, IPgpDigestCalculator checksumCalculator, PbeSecretKeyEncryptor keyEncryptor) : base(privKey, pubKey, checksumCalculator, keyEncryptor) {
		headers = Collections.UnmodifiableList(headerList);
		this.attributes = Collections.UnmodifiableList(attributes);
	}

	public ExtendedPgpSecretKey(List<PgpExtendedKeyHeader> headerList, List<PgpExtendedKeyAttribute> attributes, PgpPrivateKey privKey, PgpPublicKey pubKey, IPgpDigestCalculator checksumCalculator, bool isMasterKey, PbeSecretKeyEncryptor keyEncryptor) : base(privKey, pubKey, checksumCalculator, isMasterKey, keyEncryptor) {
		headers = Collections.UnmodifiableList(headerList);
		this.attributes = Collections.UnmodifiableList(attributes);
	}

	public ExtendedPgpSecretKey(List<PgpExtendedKeyHeader> headerList, List<PgpExtendedKeyAttribute> attributes, int certificationLevel, PgpKeyPair keyPair, string id, PgpSignatureSubpacketVector hashedPcks, PgpSignatureSubpacketVector unhashedPcks, IPgpContentSignerBuilder certificationSignerBuilder, PbeSecretKeyEncryptor keyEncryptor) : base(certificationLevel, keyPair, id, hashedPcks, unhashedPcks, certificationSignerBuilder, keyEncryptor) {
		headers = Collections.UnmodifiableList(headerList);
		this.attributes = Collections.UnmodifiableList(attributes);
	}

	public ExtendedPgpSecretKey(List<PgpExtendedKeyHeader> headerList, List<PgpExtendedKeyAttribute> attributes, PgpKeyPair masterKeyPair, PgpKeyPair keyPair, IPgpDigestCalculator checksumCalculator, IPgpContentSignerBuilder certificationSignerBuilder, PbeSecretKeyEncryptor keyEncryptor) : base(masterKeyPair, keyPair, checksumCalculator, certificationSignerBuilder, keyEncryptor) {
		headers = Collections.UnmodifiableList(headerList);
		this.attributes = Collections.UnmodifiableList(attributes);
	}

	public ExtendedPgpSecretKey(List<PgpExtendedKeyHeader> headerList, List<PgpExtendedKeyAttribute> attributes, PgpKeyPair masterKeyPair, PgpKeyPair keyPair, IPgpDigestCalculator checksumCalculator, PgpSignatureSubpacketVector hashedPcks, PgpSignatureSubpacketVector unhashedPcks, IPgpContentSignerBuilder certificationSignerBuilder, PbeSecretKeyEncryptor keyEncryptor) : base(masterKeyPair, keyPair, checksumCalculator, hashedPcks, unhashedPcks, certificationSignerBuilder, keyEncryptor) {
		headers = Collections.UnmodifiableList(headerList);
		this.attributes = Collections.UnmodifiableList(attributes);
	}

	public ExtendedPgpSecretKey(List<PgpExtendedKeyHeader> headerList, List<PgpExtendedKeyAttribute> attributes, int certificationLevel, PgpKeyPair keyPair, string id, IPgpDigestCalculator checksumCalculator, PgpSignatureSubpacketVector hashedPcks, PgpSignatureSubpacketVector unhashedPcks, IPgpContentSignerBuilder certificationSignerBuilder, PbeSecretKeyEncryptor keyEncryptor) : base(certificationLevel, keyPair, id, checksumCalculator, hashedPcks, unhashedPcks, certificationSignerBuilder, keyEncryptor) {
		headers = Collections.UnmodifiableList(headerList);
		this.attributes = Collections.UnmodifiableList(attributes);
	}

	public virtual List<PgpExtendedKeyHeader> Headers {
		get {
			return headers;
		}
	}

	public virtual List<PgpExtendedKeyAttribute> Attributes {
		get {
			return attributes;
		}
	}
}
