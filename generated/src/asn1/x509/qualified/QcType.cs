namespace Org.BouncyCastle.Asn1.X509.Qualified;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * The QcType statementInfo defined by ETSI EN 319 412-5 sec. 4.2.3, used inside
 * a QCStatement whose statementId is {@link ETSIQCObjectIdentifiers#id_etsi_qcs_QcType}.
 * <pre>
 * QcType ::= SEQUENCE OF OBJECT IDENTIFIER
 * </pre>
 * The OIDs are drawn from {@link ETSIQCObjectIdentifiers#id_etsi_qct_esign},
 * {@link ETSIQCObjectIdentifiers#id_etsi_qct_eseal} and
 * {@link ETSIQCObjectIdentifiers#id_etsi_qct_web}.
 */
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

	public virtual DerObjectIdentifier[] GetTypes() {
		return (DerObjectIdentifier[])((DerObjectIdentifier[])types.Clone());
	}

	/*
	 * Return true if the supplied QcType OID is one of the declared types.
	 */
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
