namespace Org.BouncyCastle.Asn1.X509.Qualified;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// The QcType statementInfo defined by ETSI EN 319 412-5 sec. 4.2.3, used inside
/// a QCStatement whose statementId is <see cref="IEtsiQCObjectIdentifiers.id_etsi_qcs_QcType"/>.
/// </summary>
/// <remarks>
/// <code>
/// QcType ::= SEQUENCE OF OBJECT IDENTIFIER
/// </code>
/// The OIDs are drawn from <see cref="IEtsiQCObjectIdentifiers.id_etsi_qct_esign"/>,
/// <see cref="IEtsiQCObjectIdentifiers.id_etsi_qct_eseal"/> and
/// <see cref="IEtsiQCObjectIdentifiers.id_etsi_qct_web"/>.
/// </remarks>
public partial class QcType : Asn1Encodable {
	private readonly DerObjectIdentifier[] types;

	public static QcType GetInstance(object obj) {
		if (obj is QcType) {
			return (QcType)obj;
		}
		if (obj != null) {
			return new QcType(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private QcType(Asn1Sequence seq) {
		this.types = new DerObjectIdentifier[seq.Count];
		for (int i = 0; i != types.Length; i++) {
			types[i] = DerObjectIdentifier.GetInstance(seq.GetObjectAt(i));
		}
	}

	public QcType(DerObjectIdentifier type) {
		this.types = new DerObjectIdentifier[] { type };
	}

	public QcType(DerObjectIdentifier[] types) {
		this.types = (DerObjectIdentifier[])((DerObjectIdentifier[])types.Clone());
	}

	public virtual DerObjectIdentifier[] Types {
		get {
			return (DerObjectIdentifier[])((DerObjectIdentifier[])types.Clone());
		}
	}

	/// <summary>Return true if the supplied QcType OID is one of the declared types.</summary>
	public virtual bool HasType(DerObjectIdentifier type) {
		for (int i = 0; i != types.Length; i++) {
			if (types[i].Equals(type)) {
				return true;
			}
		}
		return false;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(types.Length);
		for (int i = 0; i != types.Length; i++) {
			v.Add(types[i]);
		}
		return new DerSequence(v);
	}
}
