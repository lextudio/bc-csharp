namespace Org.BouncyCastle.Asn1.Smime;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>Handler for creating a vector S/MIME Capabilities</summary>
public partial class SmimeCapabilityVector {
	private Asn1EncodableVector capabilities = new Asn1EncodableVector();

	public virtual void AddCapability(DerObjectIdentifier capability) {
		capabilities.Add(new DerSequence(capability));
	}

	public virtual void AddCapability(DerObjectIdentifier capability, int value) {
		capabilities.Add(new DerSequence(capability, DerInteger.ValueOf(value)));
	}

	public virtual void AddCapability(DerObjectIdentifier capability, Asn1Encodable @params) {
		capabilities.Add(new DerSequence(capability, @params));
	}

	public virtual Asn1EncodableVector ToAsn1EncodableVector() {
		return capabilities;
	}
}
