namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using EncryptedPrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.EncryptedPrivateKeyInfo;
using X509CertificateStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure;

/// <summary>
/// <code>
///     EncryptedPrivateKeyObjectData ::= SEQUENCE {
///         encryptedPrivateKeyInfo EncryptedPrivateKeyInfo,
///         certificates SEQUENCE OF Certificate
///     }
/// </code>
/// </summary>
public partial class EncryptedPrivateKeyData : Asn1Encodable {
	private readonly EncryptedPrivateKeyInfo encryptedPrivateKeyInfo;

	private readonly X509CertificateStructure[] certificateChain;

	public EncryptedPrivateKeyData(EncryptedPrivateKeyInfo encryptedPrivateKeyInfo, X509CertificateStructure[] certificateChain) {
		this.encryptedPrivateKeyInfo = encryptedPrivateKeyInfo;
		this.certificateChain = new X509CertificateStructure[certificateChain.Length];
		JavaSystem.Arraycopy(certificateChain, 0, this.certificateChain, 0, certificateChain.Length);
	}

	private EncryptedPrivateKeyData(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		encryptedPrivateKeyInfo = EncryptedPrivateKeyInfo.GetInstance(seq.GetObjectAt(0));
		Asn1Sequence certSeq = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
		certificateChain = new X509CertificateStructure[certSeq.Count];
		for (int i = 0; i != certificateChain.Length; i++) {
			certificateChain[i] = X509CertificateStructure.GetInstance(certSeq.GetObjectAt(i));
		}
	}

	public static EncryptedPrivateKeyData GetInstance(object o) {
		if (o is EncryptedPrivateKeyData) {
			return (EncryptedPrivateKeyData)o;
		}
		else if (o != null) {
			return new EncryptedPrivateKeyData(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual X509CertificateStructure[] CertificateChain {
		get {
			X509CertificateStructure[] tmp = new X509CertificateStructure[certificateChain.Length];
			JavaSystem.Arraycopy(certificateChain, 0, tmp, 0, certificateChain.Length);
			return tmp;
		}
	}

	public virtual EncryptedPrivateKeyInfo EncryptedPrivateKeyInfo {
		get {
			return encryptedPrivateKeyInfo;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(encryptedPrivateKeyInfo, new DerSequence(certificateChain));
	}
}
