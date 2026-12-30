namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * Implementation of ArchiveTimeStampSequence type, as defined in RFC4998.
 * <p>
 * An ArchiveTimeStampSequence corresponds to a SEQUENCE OF ArchiveTimeStampChains and has the
 * following ASN.1 Syntax:
 * <p>
 * ArchiveTimeStampSequence ::= SEQUENCE OF ArchiveTimeStampChain
 */
public partial class ArchiveTimeStampSequence : Asn1Encodable {
	private Asn1Sequence archiveTimeStampChains;

	/*
	 * Return an ArchiveTimestampSequence from the given object.
	 *
	 * @param obj the object we want converted.
	 * @return an ArchiveTimeStampSequence instance, or null.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static ArchiveTimeStampSequence GetInstance(object obj) {
		if (obj is ArchiveTimeStampSequence) {
			return (ArchiveTimeStampSequence)obj;
		}
		else if (obj != null) {
			return new ArchiveTimeStampSequence(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private ArchiveTimeStampSequence(Asn1Sequence sequence) {
		Asn1EncodableVector vector = new Asn1EncodableVector(sequence.Count);
		Enumeration<object> objects = sequence.GetObjects();
		while (objects.HasMoreElements()) {
			vector.Add(ArchiveTimeStampChain.GetInstance(objects.NextElement()));
		}
		this.archiveTimeStampChains = new DerSequence(vector);
	}

	public ArchiveTimeStampSequence(ArchiveTimeStampChain archiveTimeStampChain) {
		this.archiveTimeStampChains = new DerSequence(archiveTimeStampChain);
	}

	public ArchiveTimeStampSequence(ArchiveTimeStampChain[] archiveTimeStampChains) {
		this.archiveTimeStampChains = new DerSequence(archiveTimeStampChains);
	}

	/*
	 * Returns the sequence of ArchiveTimeStamp chains that compose the ArchiveTimeStamp sequence.
	 *
	 * @return the {@link ASN1Sequence} containing the ArchiveTimeStamp chains.
	 */
	public virtual ArchiveTimeStampChain[] GetArchiveTimeStampChains() {
		ArchiveTimeStampChain[] rv = new ArchiveTimeStampChain[archiveTimeStampChains.Count];
		for (int i = 0; i != rv.Length; i++) {
			rv[i] = ArchiveTimeStampChain.GetInstance(archiveTimeStampChains.GetObjectAt(i));
		}
		return rv;
	}

	public virtual int Count {
		get {
			return archiveTimeStampChains.Count;
		}
	}

	/*
	 * Adds an {@link ArchiveTimeStampChain} to the ArchiveTimeStamp sequence.
	 *
	 * @param chain the {@link ArchiveTimeStampChain} to add
	 * @return returns the modified sequence.
	 */
	public virtual ArchiveTimeStampSequence Append(ArchiveTimeStampChain chain) {
		Asn1EncodableVector v = new Asn1EncodableVector(archiveTimeStampChains.Count + 1);
		for (int i = 0; i != archiveTimeStampChains.Count; i++) {
			v.Add(archiveTimeStampChains.GetObjectAt(i));
		}
		v.Add(chain);
		return new ArchiveTimeStampSequence(new DerSequence(v));
	}

	public override Asn1Object ToAsn1Object() {
		return archiveTimeStampChains;
	}
}
