namespace Org.BouncyCastle.Asn1.IsisMtt.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>A declaration of majority.</summary>
/// <remarks>
/// <code>
///           DeclarationOfMajoritySyntax ::= CHOICE
///           {
///             notYoungerThan [0] IMPLICIT INTEGER,
///             fullAgeAtCountry [1] IMPLICIT SEQUENCE
///             {
///               fullAge BOOLEAN DEFAULT TRUE,
///               country PrintableString (SIZE(2))
///             }
///             dateOfBirth [2] IMPLICIT GeneralizedTime
///           }
/// </code>
/// <para>
/// fullAgeAtCountry indicates the majority of the owner with respect to the laws
/// of a specific country.</para>
/// </remarks>
public partial class DeclarationOfMajority : Asn1Encodable, IAsn1Choice {
	public const int notYoungerThan = 0;

	public const int fullAgeAtCountry = 1;

	public const int dateOfBirth = 2;

	private Asn1TaggedObject declaration;

	public DeclarationOfMajority(int notYoungerThan) {
		declaration = new DerTaggedObject(false, 0, DerInteger.ValueOf(notYoungerThan));
	}

	public DeclarationOfMajority(bool fullAge, string country) {
		if (country.Length > 2) {
			throw new System.ArgumentException("country can only be 2 characters");
		}
		if (fullAge) {
			declaration = new DerTaggedObject(false, 1, new DerSequence(new DerPrintableString(country, true)));
		}
		else {
			declaration = new DerTaggedObject(false, 1, new DerSequence(DerBoolean.False, new DerPrintableString(country, true)));
		}
	}

	public DeclarationOfMajority(Asn1GeneralizedTime dateOfBirth) {
		declaration = new DerTaggedObject(false, 2, dateOfBirth);
	}

	private DeclarationOfMajority(Asn1TaggedObject o) {
		if (o.TagNo > 2) {
			throw new System.ArgumentException("Bad tag number: " + o.TagNo);
		}
		declaration = o;
	}

	public static DeclarationOfMajority GetInstance(object obj) {
		if (obj == null || obj is DeclarationOfMajority) {
			return (DeclarationOfMajority)obj;
		}
		if (obj is Asn1TaggedObject) {
			return new DeclarationOfMajority(Asn1TaggedObject.GetContextInstance(obj));
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <returns>a DERObject</returns>
	/// <remarks>
	/// Returns:
	/// <code>
	///           DeclarationOfMajoritySyntax ::= CHOICE
	///           {
	///             notYoungerThan [0] IMPLICIT INTEGER,
	///             fullAgeAtCountry [1] IMPLICIT SEQUENCE
	///             {
	///               fullAge BOOLEAN DEFAULT TRUE,
	///               country PrintableString (SIZE(2))
	///             }
	///             dateOfBirth [2] IMPLICIT GeneralizedTime
	///           }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return declaration;
	}

	public virtual int Type {
		get {
			return declaration.TagNo;
		}
	}

	/// <returns>notYoungerThan if that's what we are, -1 otherwise</returns>
	public virtual int NotYoungerThan {
		get {
			if (declaration.TagNo != 0) {
				return -1;
			}
			return DerInteger.GetInstance(declaration, false).IntValueExact;
		}
	}

	public virtual Asn1Sequence FullAgeAtCountry {
		get {
			if (declaration.TagNo != 1) {
				return null;
			}
			return Asn1Sequence.GetInstance(declaration, false);
		}
	}

	public virtual Asn1GeneralizedTime DateOfBirth {
		get {
			if (declaration.TagNo != 2) {
				return null;
			}
			return Asn1GeneralizedTime.GetInstance(declaration, false);
		}
	}
}
