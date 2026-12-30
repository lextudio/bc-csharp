namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/*
 * Builder and holder class for preparing SP 800-56A compliant OtherInfo. The data is ultimately encoded as a DER SEQUENCE.
 * Empty octet strings are used to represent nulls in compulsory fields.
 */
public partial class DerOtherInfo {
	/*
	 * Builder to create OtherInfo
	 */
	public sealed partial class Builder {
		internal readonly AlgorithmIdentifier algorithmID;

		internal readonly Asn1OctetString partyUInfo;

		internal readonly Asn1OctetString partyVInfo;

		internal Asn1TaggedObject suppPubInfo;

		internal Asn1TaggedObject suppPrivInfo;

		/*
		 * Create a basic builder with just the compulsory fields.
		 *
		 * @param algorithmID the algorithm associated with this invocation of the KDF.
		 * @param partyUInfo  sender party info.
		 * @param partyVInfo  receiver party info.
		 */
		public Builder(AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo) {
			this.algorithmID = algorithmID;
			this.partyUInfo = DerUtilities.GetOctetString(partyUInfo);
			this.partyVInfo = DerUtilities.GetOctetString(partyVInfo);
		}

		/*
		 * Add optional supplementary public info (DER tagged, implicit, 0).
		 *
		 * @param suppPubInfo supplementary public info.
		 * @return  the current builder instance.
		 */
		public DerOtherInfo.Builder WithSuppPubInfo(byte[] suppPubInfo) {
			this.suppPubInfo = new DerTaggedObject(false, 0, DerUtilities.GetOctetString(suppPubInfo));
			return this;
		}

		/*
		 * Add optional supplementary private info (DER tagged, implicit, 1).
		 *
		 * @param suppPrivInfo supplementary private info.
		 * @return the current builder instance.
		 */
		public DerOtherInfo.Builder WithSuppPrivInfo(byte[] suppPrivInfo) {
			this.suppPrivInfo = new DerTaggedObject(false, 1, DerUtilities.GetOctetString(suppPrivInfo));
			return this;
		}

		/*
		 * Build the KTSOtherInfo.
		 *
		 * @return an KTSOtherInfo containing the data.
		 */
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

	public virtual byte[] GetEncoded() {
		return sequence.GetEncoded();
	}
}
