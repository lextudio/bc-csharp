namespace Org.BouncyCastle.Asn1.X509.Qualified;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>The QCStatement object.</summary>
/// <remarks>
/// <code>
/// QCStatement ::= SEQUENCE {
///   statementId        OBJECT IDENTIFIER,
///   statementInfo      ANY DEFINED BY statementId OPTIONAL}
/// </code>
/// </remarks>
public partial class QCStatement : Asn1Encodable, IEtsiQCObjectIdentifiers, IRfc3739QCObjectIdentifiers {
	internal DerObjectIdentifier qcStatementId;

	internal Asn1Encodable qcStatementInfo;

	public static QCStatement GetInstance(object obj) {
		if (obj is QCStatement) {
			return (QCStatement)obj;
		}
		if (obj != null) {
			return new QCStatement(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private QCStatement(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.Objects;
		// qcStatementId
		qcStatementId = DerObjectIdentifier.GetInstance(e.NextElement());
		// qcstatementInfo
		if (e.HasMoreElements()) {
			qcStatementInfo = (Asn1Encodable)e.NextElement();
		}
	}

	public QCStatement(DerObjectIdentifier qcStatementId) {
		this.qcStatementId = qcStatementId;
		this.qcStatementInfo = null;
	}

	public QCStatement(DerObjectIdentifier qcStatementId, Asn1Encodable qcStatementInfo) {
		this.qcStatementId = qcStatementId;
		this.qcStatementInfo = qcStatementInfo;
	}

	public virtual DerObjectIdentifier StatementId {
		get {
			return qcStatementId;
		}
	}

	public virtual Asn1Encodable StatementInfo {
		get {
			return qcStatementInfo;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector seq = new Asn1EncodableVector(2);
		seq.Add(qcStatementId);
		if (qcStatementInfo != null) {
			seq.Add(qcStatementInfo);
		}
		return new DerSequence(seq);
	}
}
