namespace Org.BouncyCastle.Asn1.Mozilla;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;

/// <summary>
/// This is designed to parse
/// the PublicKeyAndChallenge created by the KEYGEN tag included by
/// Mozilla based browsers.
/// </summary>
/// <remarks>
/// <code>
///  PublicKeyAndChallenge ::= SEQUENCE {
///    spki SubjectPublicKeyInfo,
///    challenge IA5STRING
///  }
/// </code>
/// </remarks>
public partial class PublicKeyAndChallenge : Asn1Encodable {
	private Asn1Sequence pkacSeq;

	private global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo spki;

	private Asn1ia5String challenge;

	public static PublicKeyAndChallenge GetInstance(object obj) {
		if (obj is PublicKeyAndChallenge) {
			return (PublicKeyAndChallenge)obj;
		}
		else if (obj != null) {
			return new PublicKeyAndChallenge(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private PublicKeyAndChallenge(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		pkacSeq = seq;
		spki = global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo.GetInstance(seq.GetObjectAt(0));
		challenge = Asn1ia5String.GetInstance(seq.GetObjectAt(1));
	}

	public override Asn1Object ToAsn1Object() {
		return pkacSeq;
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo SubjectPublicKeyInfo {
		get {
			return spki;
		}
	}

	/// <remarks>Deprecated. Use <see cref="PublicKeyAndChallenge.ChallengeIA5"/> instead.</remarks>
	public virtual DerIA5String Challenge {
		get {
			return null == challenge || challenge is DerIA5String ? (DerIA5String)challenge : new DerIA5String(challenge.String, false);
		}
	}

	public virtual Asn1ia5String ChallengeIA5 {
		get {
			return challenge;
		}
	}
}
