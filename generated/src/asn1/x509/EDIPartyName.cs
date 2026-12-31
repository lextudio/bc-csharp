namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;

/// <summary>
/// <code>
/// EDIPartyName ::= Sequence {
///      nameAssigner            [0]     DirectoryString OPTIONAL,
///      partyName               [1]     DirectoryString }
/// </code>
/// </summary>
public partial class EdiPartyName : Asn1Encodable {
	public static EdiPartyName GetInstance(object obj) {
		if (obj is EdiPartyName) {
			return (EdiPartyName)obj;
		}
		else if (obj != null) {
			return new EdiPartyName(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static EdiPartyName GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new EdiPartyName(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
	}

	private readonly DirectoryString nameAssigner;

	private readonly DirectoryString partyName;

	private EdiPartyName(Asn1Sequence seq) {
		int count = seq.Count;
		int pos = 0;
		if (count < 1 || count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		// DirectoryString is a CHOICE type, so use explicit tagging despite IMPLICIT TAGS
		// nameAssigner [0] DirectoryString OPTIONAL
		DirectoryString nameAssigner = null;
		if (pos < count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				nameAssigner = DirectoryString.GetTagged(tag0, true);
			}
		}
		this.nameAssigner = nameAssigner;
		Asn1TaggedObject tag1 = Asn1TaggedObject.GetContextInstance(seq.GetObjectAt(pos++), 1);
		this.partyName = DirectoryString.GetTagged(tag1, true);
		if (pos != count) {
			throw new System.ArgumentException("Unexpected elements in sequence");
		}
	}

	public EdiPartyName(DirectoryString nameAssigner, DirectoryString partyName) {
		if (partyName == null) {
			throw new System.ArgumentNullException(null, "'partyName' cannot be null");
		}
		this.nameAssigner = nameAssigner;
		this.partyName = partyName;
	}

	public virtual DirectoryString NameAssigner {
		get {
			return nameAssigner;
		}
	}

	public virtual DirectoryString PartyName {
		get {
			return partyName;
		}
	}

	public override Asn1Object ToAsn1Object() {
		// DirectoryString is a CHOICE type, so the [0] and [1] tags are explicit despite the
		// IMPLICIT TAGS of the RFC 5280 module - the same reasoning the decoder above applies.
		// Emitting the DirectoryStrings untagged left the encoder unable to parse its own output.
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (nameAssigner != null) {
			v.Add(new DerTaggedObject(true, 0, nameAssigner));
		}
		v.Add(new DerTaggedObject(true, 1, partyName));
		return new DerSequence(v);
	}
}
