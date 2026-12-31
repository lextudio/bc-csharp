namespace Org.BouncyCastle.Asn1.IsisMtt.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;

/// <summary>An Admissions structure.</summary>
/// <seealso cref="AdmissionSyntax"/>
/// <seealso cref="ProfessionInfo"/>
/// <seealso cref="NamingAuthority"/>
/// <remarks>
/// <code>
///            Admissions ::= SEQUENCE
///            {
///              admissionAuthority [0] EXPLICIT GeneralName OPTIONAL
///              namingAuthority [1] EXPLICIT NamingAuthority OPTIONAL
///              professionInfos SEQUENCE OF ProfessionInfo
///            }
/// </code>
/// </remarks>
public partial class Admissions : Asn1Encodable {
	private GeneralName admissionAuthority;

	private global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority namingAuthority;

	private Asn1Sequence professionInfos;

	public static Admissions GetInstance(object obj) {
		if (obj == null || obj is Admissions) {
			return (Admissions)obj;
		}
		if (obj is Asn1Sequence) {
			return new Admissions((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Constructor from ASN1Sequence.</summary>
	/// <param name="seq">The ASN.1 sequence.</param>
	/// <remarks>
	/// The sequence is of type ProcurationSyntax:
	/// <code>
	///            Admissions ::= SEQUENCE
	///            {
	///              admissionAuthority [0] EXPLICIT GeneralName OPTIONAL
	///              namingAuthority [1] EXPLICIT NamingAuthority OPTIONAL
	///              professionInfos SEQUENCE OF ProfessionInfo
	///            }
	/// </code>
	/// </remarks>
	private Admissions(Asn1Sequence seq) {
		if (seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.Objects;
		Asn1Encodable o = (Asn1Encodable)e.NextElement();
		if (o is Asn1TaggedObject) {
			switch (((Asn1TaggedObject)o).TagNo) {
			case 0:
				admissionAuthority = GeneralName.GetInstance((Asn1TaggedObject)o, true);
				break;
			case 1:
				namingAuthority = global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.GetInstance((Asn1TaggedObject)o, true);
				break;
			default:
				throw new System.ArgumentException("Bad tag number: " + ((Asn1TaggedObject)o).TagNo);
			}
			o = (Asn1Encodable)e.NextElement();
		}
		if (o is Asn1TaggedObject) {
			switch (((Asn1TaggedObject)o).TagNo) {
			case 1:
				namingAuthority = global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.GetInstance((Asn1TaggedObject)o, true);
				break;
			default:
				throw new System.ArgumentException("Bad tag number: " + ((Asn1TaggedObject)o).TagNo);
			}
			o = (Asn1Encodable)e.NextElement();
		}
		professionInfos = Asn1Sequence.GetInstance(o);
		if (e.HasMoreElements()) {
			throw new System.ArgumentException("Bad object encountered: " + e.NextElement().GetType());
		}
	}

	/// <summary>Constructor from a given details.</summary>
	/// <param name="admissionAuthority">The admission authority.</param>
	/// <param name="namingAuthority">The naming authority.</param>
	/// <param name="professionInfos">The profession infos.</param>
	/// <remarks>Parameter <c>professionInfos</c> is mandatory.</remarks>
	public Admissions(GeneralName admissionAuthority, global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority namingAuthority, ProfessionInfo[] professionInfos) {
		this.admissionAuthority = admissionAuthority;
		this.namingAuthority = namingAuthority;
		this.professionInfos = new DerSequence(professionInfos);
	}

	public virtual GeneralName AdmissionAuthority {
		get {
			return admissionAuthority;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority NamingAuthority {
		get {
			return namingAuthority;
		}
	}

	public virtual ProfessionInfo[] ProfessionInfos {
		get {
			ProfessionInfo[] infos = new ProfessionInfo[professionInfos.Count];
			int count = 0;
			for (Enumeration<object> e = professionInfos.Objects; e.HasMoreElements(); ) {
				infos[count++] = ProfessionInfo.GetInstance(e.NextElement());
			}
			return infos;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <returns>an ASN1Primitive</returns>
	/// <remarks>
	/// Returns:
	/// <code>
	///       Admissions ::= SEQUENCE
	///       {
	///         admissionAuthority [0] EXPLICIT GeneralName OPTIONAL
	///         namingAuthority [1] EXPLICIT NamingAuthority OPTIONAL
	///         professionInfos SEQUENCE OF ProfessionInfo
	///       }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector vec = new Asn1EncodableVector(3);
		if (admissionAuthority != null) {
			vec.Add(new DerTaggedObject(true, 0, admissionAuthority));
		}
		if (namingAuthority != null) {
			vec.Add(new DerTaggedObject(true, 1, namingAuthority));
		}
		vec.Add(professionInfos);
		return new DerSequence(vec);
	}
}
