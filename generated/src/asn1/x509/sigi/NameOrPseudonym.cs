namespace Org.BouncyCastle.Asn1.X509.SigI;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;
using IAsn1String = Org.BouncyCastle.Asn1.IAsn1String;

/// <summary>Structure for a name or pseudonym.</summary>
/// <seealso cref="PersonalData"/>
/// <remarks>
/// <code>
///       NameOrPseudonym ::= CHOICE {
///            surAndGivenName SEQUENCE {
///              surName DirectoryString,
///              givenName SEQUENCE OF DirectoryString
///         },
///            pseudonym DirectoryString
///       }
/// </code>
/// </remarks>
public partial class NameOrPseudonym : Asn1Encodable, IAsn1Choice {
	private DirectoryString pseudonym;

	private DirectoryString surname;

	private Asn1Sequence givenName;

	public static NameOrPseudonym GetInstance(object obj) {
		if (obj == null || obj is NameOrPseudonym) {
			return (NameOrPseudonym)obj;
		}
		if (obj is IAsn1String) {
			return new NameOrPseudonym(DirectoryString.GetInstance(obj));
		}
		if (obj is Asn1Sequence) {
			return new NameOrPseudonym((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Constructor from DirectoryString.</summary>
	/// <param name="pseudonym">pseudonym value to use.</param>
	/// <remarks>
	/// The sequence is of type NameOrPseudonym:
	/// <code>
	///       NameOrPseudonym ::= CHOICE {
	///            surAndGivenName SEQUENCE {
	///              surName DirectoryString,
	///              givenName SEQUENCE OF DirectoryString
	///         },
	///            pseudonym DirectoryString
	///       }
	/// </code>
	/// </remarks>
	public NameOrPseudonym(DirectoryString pseudonym) {
		this.pseudonym = pseudonym;
	}

	/// <summary>Constructor from ASN1Sequence.</summary>
	/// <param name="seq">The ASN.1 sequence.</param>
	/// <remarks>
	/// The sequence is of type NameOrPseudonym:
	/// <code>
	///       NameOrPseudonym ::= CHOICE {
	///            surAndGivenName SEQUENCE {
	///              surName DirectoryString,
	///              givenName SEQUENCE OF DirectoryString
	///         },
	///            pseudonym DirectoryString
	///       }
	/// </code>
	/// </remarks>
	private NameOrPseudonym(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		if (!(seq.GetObjectAt(0) is IAsn1String)) {
			throw new System.ArgumentException("Bad object encountered: " + seq.GetObjectAt(0).GetType());
		}
		surname = DirectoryString.GetInstance(seq.GetObjectAt(0));
		givenName = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
	}

	/// <summary>Constructor from a given details.</summary>
	/// <param name="pseudonym">The pseudonym.</param>
	public NameOrPseudonym(string pseudonym) : this(new DirectoryString(pseudonym)) {
	}

	/// <summary>Constructor from a given details.</summary>
	/// <param name="surname">The surname.</param>
	/// <param name="givenName">A sequence of directory strings making up the givenName</param>
	public NameOrPseudonym(DirectoryString surname, Asn1Sequence givenName) {
		this.surname = surname;
		this.givenName = givenName;
	}

	public virtual DirectoryString Pseudonym {
		get {
			return pseudonym;
		}
	}

	public virtual DirectoryString Surname {
		get {
			return surname;
		}
	}

	public virtual DirectoryString[] GivenName {
		get {
			DirectoryString[] items = new DirectoryString[givenName.Count];
			int count = 0;
			for (Enumeration<object> e = givenName.Objects; e.HasMoreElements(); ) {
				items[count++] = DirectoryString.GetInstance(e.NextElement());
			}
			return items;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <returns>a DERObject</returns>
	/// <remarks>
	/// Returns:
	/// <code>
	///       NameOrPseudonym ::= CHOICE {
	///            surAndGivenName SEQUENCE {
	///              surName DirectoryString,
	///              givenName SEQUENCE OF DirectoryString
	///         },
	///            pseudonym DirectoryString
	///       }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		if (pseudonym != null) {
			return pseudonym.ToAsn1Object();
		}
		else {
			return new DerSequence(surname, givenName);
		}
	}
}
