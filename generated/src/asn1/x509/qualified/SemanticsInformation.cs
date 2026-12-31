namespace Org.BouncyCastle.Asn1.X509.Qualified;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;

/// <summary>The SemanticsInformation object.</summary>
/// <remarks>
/// <code>
///       SemanticsInformation ::= SEQUENCE {
///         semanticsIdentifier        OBJECT IDENTIFIER   OPTIONAL,
///         nameRegistrationAuthorities NameRegistrationAuthorities
///                                                         OPTIONAL }
///         (WITH COMPONENTS {..., semanticsIdentifier PRESENT}|
///          WITH COMPONENTS {..., nameRegistrationAuthorities PRESENT})
///
///     NameRegistrationAuthorities ::=  SEQUENCE SIZE (1..MAX) OF
///         GeneralName
/// </code>
/// </remarks>
public partial class SemanticsInformation : Asn1Encodable {
	private DerObjectIdentifier semanticsIdentifier;

	private GeneralName[] nameRegistrationAuthorities;

	public static SemanticsInformation GetInstance(object obj) {
		if (obj is SemanticsInformation) {
			return (SemanticsInformation)obj;
		}
		if (obj != null) {
			return new SemanticsInformation(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private SemanticsInformation(Asn1Sequence seq) {
		if (seq.Count < 1) {
			throw new System.ArgumentException("no objects in SemanticsInformation");
		}
		// semanticsIdentifier OPTIONAL, then nameRegistrationAuthorities OPTIONAL, at least one present
		int i = 0;
		if (seq.GetObjectAt(0) is DerObjectIdentifier) {
			semanticsIdentifier = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
			i++;
		}
		if (i < seq.Count) {
			Asn1Sequence generalNameSeq = Asn1Sequence.GetInstance(seq.GetObjectAt(i++));
			nameRegistrationAuthorities = new GeneralName[generalNameSeq.Count];
			for (int j = 0; j < generalNameSeq.Count; j++) {
				nameRegistrationAuthorities[j] = GeneralName.GetInstance(generalNameSeq.GetObjectAt(j));
			}
		}
		if (i != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + i);
		}
	}

	public SemanticsInformation(DerObjectIdentifier semanticsIdentifier, GeneralName[] generalNames) {
		this.semanticsIdentifier = semanticsIdentifier;
		this.nameRegistrationAuthorities = CloneNames(generalNames);
	}

	public SemanticsInformation(DerObjectIdentifier semanticsIdentifier) {
		this.semanticsIdentifier = semanticsIdentifier;
		this.nameRegistrationAuthorities = null;
	}

	public SemanticsInformation(GeneralName[] generalNames) {
		this.semanticsIdentifier = null;
		this.nameRegistrationAuthorities = CloneNames(generalNames);
	}

	public virtual DerObjectIdentifier SemanticsIdentifier {
		get {
			return semanticsIdentifier;
		}
	}

	public virtual GeneralName[] NameRegistrationAuthorities {
		get {
			return CloneNames(nameRegistrationAuthorities);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector seq = new Asn1EncodableVector(2);
		if (this.semanticsIdentifier != null) {
			seq.Add(semanticsIdentifier);
		}
		if (this.nameRegistrationAuthorities != null) {
			seq.Add(new DerSequence(nameRegistrationAuthorities));
		}
		return new DerSequence(seq);
	}

	private static GeneralName[] CloneNames(GeneralName[] names) {
		if (names != null) {
			GeneralName[] tmp = new GeneralName[names.Length];
			JavaSystem.Arraycopy(names, 0, tmp, 0, names.Length);
			return tmp;
		}
		return null;
	}
}
