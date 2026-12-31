namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/// <summary>
/// Builder and holder class for preparing SP 800-56A compliant OtherInfo. The data is ultimately encoded as a DER SEQUENCE.
/// Empty octet strings are used to represent nulls in compulsory fields.
/// </summary>
public partial class DerOtherInfo {
	/// <summary>Builder to create OtherInfo</summary>
	public sealed partial class Builder {
		internal readonly AlgorithmIdentifier algorithmID;

		internal readonly Asn1OctetString partyUInfo;

		internal readonly Asn1OctetString partyVInfo;

		internal Asn1TaggedObject suppPubInfo;

		internal Asn1TaggedObject suppPrivInfo;

		/// <summary>Create a basic builder with just the compulsory fields.</summary>
		/// <param name="algorithmID">the algorithm associated with this invocation of the KDF.</param>
		/// <param name="partyUInfo">sender party info.</param>
		/// <param name="partyVInfo">receiver party info.</param>
		public Builder(AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo) {
			this.algorithmID = algorithmID;
			this.partyUInfo = DerUtilities.GetOctetString(partyUInfo);
			this.partyVInfo = DerUtilities.GetOctetString(partyVInfo);
		}

		/// <summary>Add optional supplementary public info (DER tagged, implicit, 0).</summary>
		/// <param name="suppPubInfo">supplementary public info.</param>
		/// <returns>the current builder instance.</returns>
		public DerOtherInfo.Builder WithSuppPubInfo(byte[] suppPubInfo) {
			this.suppPubInfo = new DerTaggedObject(false, 0, DerUtilities.GetOctetString(suppPubInfo));
			return this;
		}

		/// <summary>Add optional supplementary private info (DER tagged, implicit, 1).</summary>
		/// <param name="suppPrivInfo">supplementary private info.</param>
		/// <returns>the current builder instance.</returns>
		public DerOtherInfo.Builder WithSuppPrivInfo(byte[] suppPrivInfo) {
			this.suppPrivInfo = new DerTaggedObject(false, 1, DerUtilities.GetOctetString(suppPrivInfo));
			return this;
		}

		/// <summary>Build the KTSOtherInfo.</summary>
		/// <returns>an KTSOtherInfo containing the data.</returns>
		public DerOtherInfo Build() {
			Asn1EncodableVector v = new Asn1EncodableVector();
			v.Add(algorithmID);
			v.Add(partyUInfo);
			v.Add(partyVInfo);
			if (suppPubInfo != null) {
				v.Add(suppPubInfo);
			}
			if (suppPrivInfo != null) {
				v.Add(suppPrivInfo);
			}
			return new DerOtherInfo(new DerSequence(v));
		}
	}

	private readonly DerSequence sequence;

	private DerOtherInfo(DerSequence sequence) {
		this.sequence = sequence;
	}

	public virtual byte[] Encoded {
		get {
			return sequence.GetEncoded();
		}
	}
}
