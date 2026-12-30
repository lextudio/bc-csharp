namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * Implementation of ArchiveTimeStampChain type, as defined in RFC4998 and RFC6283.
 * <p>
 * An ArchiveTimeStampChain corresponds to a SEQUENCE OF ArchiveTimeStamps, and has the following
 * ASN.1 Syntax:
 * <p>
 * ArchiveTimeStampChain ::= SEQUENCE OF ArchiveTimeStamp
 */
public partial class ArchiveTimeStampChain : Asn1Encodable {
	private Asn1Sequence archiveTimeStamps;

	/*
	 * Return an ArchiveTimeStampChain from the given object.
	 *
	 * @param obj the object we want converted.
	 * @return an ArchiveTimeStampChain instance, or null.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static ArchiveTimeStampChain GetInstance(object obj) {
		if (obj is ArchiveTimeStampChain) {
			return (ArchiveTimeStampChain)obj;
		}
		else if (obj != null) {
			return new ArchiveTimeStampChain(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public ArchiveTimeStampChain(ArchiveTimeStamp archiveTimeStamp) {
		this.archiveTimeStamps = new DerSequence(archiveTimeStamp);
	}

	public ArchiveTimeStampChain(ArchiveTimeStamp[] archiveTimeStamps) {
		this.archiveTimeStamps = new DerSequence(archiveTimeStamps);
	}

	private ArchiveTimeStampChain(Asn1Sequence sequence) {
		Asn1EncodableVector vector = new Asn1EncodableVector(sequence.Count);
		Enumeration<object> objects = sequence.GetObjects();
		while (objects.HasMoreElements()) {
			vector.Add(ArchiveTimeStamp.GetInstance(objects.NextElement()));
		}
		this.archiveTimeStamps = new DerSequence(vector);
	}

	public virtual ArchiveTimeStamp[] GetArchiveTimestamps() {
		ArchiveTimeStamp[] rv = new ArchiveTimeStamp[archiveTimeStamps.Count];
		for (int i = 0; i != rv.Length; i++) {
			rv[i] = ArchiveTimeStamp.GetInstance(archiveTimeStamps.GetObjectAt(i));
		}
		return rv;
	}

	/*
	 * Adds an {@link ArchiveTimeStamp} object to the archive timestamp chain.
	 *
	 * @param archiveTimeStamp the {@link ArchiveTimeStamp} to add.
	 * @return returns the modified chain.
	 */
	public virtual ArchiveTimeStampChain Append(ArchiveTimeStamp archiveTimeStamp) {
		Asn1EncodableVector v = new Asn1EncodableVector(archiveTimeStamps.Count + 1);
		for (int i = 0; i != archiveTimeStamps.Count; i++) {
			v.Add(archiveTimeStamps.GetObjectAt(i));
		}
		v.Add(archiveTimeStamp);
		return new ArchiveTimeStampChain(new DerSequence(v));
	}

	public override Asn1Object ToAsn1Object() {
		return archiveTimeStamps;
	}
}
