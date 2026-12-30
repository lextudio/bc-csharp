namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Builder and holder class for preparing SP 800-56A compliant MacData. Elements in the data are encoded
 * as DER objects with empty octet strings used to represent nulls in compulsory fields.
 */
public sealed partial class DerMacData {
	public partial class Type : Org.BouncyCastle.Sharpen.Enum {
		public static readonly Type UNILATERALU = (Type)new Type("KC_1_U").Init("UNILATERALU", 0);

		public static readonly Type UNILATERALV = (Type)new Type("KC_1_V").Init("UNILATERALV", 1);

		public static readonly Type BILATERALU = (Type)new Type("KC_2_U").Init("BILATERALU", 2);

		public static readonly Type BILATERALV = (Type)new Type("KC_2_V").Init("BILATERALV", 3);

		private static readonly Type[] values_ = { UNILATERALU, UNILATERALV, BILATERALU, BILATERALV };

		public static Type[] Values() {
			return (Type[])values_.Clone();
		}

		public static Type ValueOf(string name) {
			return (Type)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(Type), name);
		}

		internal readonly string enc;

		internal Type(string enc) {
			this.enc = enc;
		}

		public virtual byte[] GetHeader() {
			return Strings.ToByteArray(enc);
		}
	}

	/*
	 * Builder to create OtherInfo
	 */
	public sealed partial class Builder {
		internal readonly DerMacData.Type type;

		internal Asn1OctetString idU;

		internal Asn1OctetString idV;

		internal Asn1OctetString ephemDataU;

		internal Asn1OctetString ephemDataV;

		internal byte[] text;

		/*
		 * Create a basic builder with just the compulsory fields.
		 *
		 * @param type the MAC header
		 * @param idU  sender party ID.
		 * @param idV  receiver party ID.
		 * @param ephemDataU ephemeral data from sender.
		 * @param ephemDataV ephemeral data from receiver.
		 */
		public Builder(DerMacData.Type type, byte[] idU, byte[] idV, byte[] ephemDataU, byte[] ephemDataV) {
			this.type = type;
			this.idU = DerUtilities.GetOctetString(idU);
			this.idV = DerUtilities.GetOctetString(idV);
			this.ephemDataU = DerUtilities.GetOctetString(ephemDataU);
			this.ephemDataV = DerUtilities.GetOctetString(ephemDataV);
		}

		/*
		 * Add optional text.
		 *
		 * @param text optional agreed text to add to the MAC.
		 * @return the current builder instance.
		 */
		public DerMacData.Builder WithText(byte[] text) {
			this.text = DerUtilities.ToByteArray(new DerTaggedObject(false, 0, DerUtilities.GetOctetString(text)));
			return this;
		}

		public DerMacData Build() {
			switch (type.Ordinal()) {
			case 0 /* UNILATERALU */:
			case 2 /* BILATERALU */:
				return new DerMacData(Concatenate(type.GetHeader(), DerUtilities.ToByteArray(idU), DerUtilities.ToByteArray(idV), DerUtilities.ToByteArray(ephemDataU), DerUtilities.ToByteArray(ephemDataV), text));
			case 1 /* UNILATERALV */:
			case 3 /* BILATERALV */:
				return new DerMacData(Concatenate(type.GetHeader(), DerUtilities.ToByteArray(idV), DerUtilities.ToByteArray(idU), DerUtilities.ToByteArray(ephemDataV), DerUtilities.ToByteArray(ephemDataU), text));
			}
			throw new System.InvalidOperationException("Unknown type encountered in build");
			// should never happen
		}

		internal byte[] Concatenate(byte[] header, byte[] id1, byte[] id2, byte[] ed1, byte[] ed2, byte[] text) {
			return Arrays.Concatenate(Arrays.Concatenate(header, id1, id2), Arrays.Concatenate(ed1, ed2, text));
		}
	}

	private readonly byte[] macData;

	private DerMacData(byte[] macData) {
		this.macData = macData;
	}

	public byte[] GetMacData() {
		return Arrays.Clone(macData);
	}
}
