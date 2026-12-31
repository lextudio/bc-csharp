namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>DER Generalized time object.</summary>
/// <remarks>
/// 11: Restrictions on BER employed by both CER and DER
/// 11.7 GeneralizedTime
/// <para>
/// 11.7.1 The encoding shall terminate with a "Z",
/// as described in the ITU-T Rec. X.680 | ISO/IEC 8824-1 clause on
/// GeneralizedTime.
/// </para><para>
/// 11.7.2 The seconds element shall always be present.
/// </para>
/// <para>
/// 11.7.3 The fractional-seconds elements, if present,
/// shall omit all trailing zeros; if the elements correspond to 0,
/// they shall be wholly omitted, and the decimal point element also
/// shall be omitted.</para>
/// </remarks>
public partial class DerGeneralizedTime : Asn1GeneralizedTime {
	public DerGeneralizedTime(byte[] time) : base(time) {
	}

	public DerGeneralizedTime(System.DateTime time) : base(time) {
		Date time_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(time);
	}

	public DerGeneralizedTime(string time) : base(time) {
	}

	private byte[] GetDERTime() {
		if (contents[contents.Length - 1] != 'Z') {
			return contents;
			// TODO: is there a better way?
		}
		// DER is YYYYMMDDHHMMSS[.fff]Z: seconds always present, a fraction only of a second, with no
		// trailing zeros and '.' as the separator. X.680 also allows the minutes and seconds to be left
		// out, and a fraction of whichever unit comes last, so that fraction is carried down into
		// minutes and seconds. It always comes out exact: a decimal fraction of 3600 or 60 seconds is
		// a decimal number of seconds.
		int end = contents.Length - 1;
		int whole = HasMinutes() ? (HasSeconds() ? 14 : 12) : 10;
		int unitSeconds = (whole == 10) ? 3600 : (whole == 12) ? 60 : 1;
		int fractionStart = whole + 1;
		bool hasFraction = whole < end && (contents[whole] == '.' || contents[whole] == ',');
		// The fraction is multiplied by unitSeconds one digit at a time from the right: the carry out of
		// the leading digit is the whole number of seconds, the digits left behind are the fraction of a
		// second. This is linear in the length of the fraction, which the encoding does not bound.
		int seconds = 0;
		byte[] secondsFraction = new byte[hasFraction ? end - fractionStart : 0];
		int fractionLength = secondsFraction.Length;
		if (fractionLength != 0) {
			int carry = 0;
			for (int i = fractionLength - 1; i >= 0; i--) {
				int digit = (sbyte)contents[fractionStart + i] - '0';
				if (digit < 0 || digit > 9) {
					throw new System.ArgumentException("invalid fraction in GeneralizedTime");
				}
				int v = digit * unitSeconds + carry;
				secondsFraction[i] = (byte)('0' + v % 10);
				carry = v / 10;
			}
			seconds = carry;
			while (fractionLength > 0 && secondsFraction[fractionLength - 1] == '0') {
				fractionLength--;
			}
		}
		StringBuffer derTime = new StringBuffer(Strings.FromByteArray(Arrays.CopyOfRange(contents, 0, whole)));
		if (whole == 10) {
			AppendTwoDigits(derTime, seconds / 60);
			AppendTwoDigits(derTime, seconds % 60);
		}
		else if (whole == 12) {
			AppendTwoDigits(derTime, seconds);
		}
		if (fractionLength != 0) {
			derTime.Append('.').Append(Strings.FromByteArray(Arrays.CopyOfRange(secondsFraction, 0, fractionLength)));
		}
		derTime.Append('Z');
		return Strings.ToByteArray(derTime.ToString());
	}

	private static void AppendTwoDigits(StringBuffer buf, int value) {
		if (value < 10) {
			buf.Append('0');
		}
		buf.Append(value);
	}

	internal override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, GetDERTime().Length);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingDL(withTag, IBerTags.GeneralizedTime, GetDERTime());
	}

	internal override Asn1Object ToDERObject() {
		return this;
	}

	internal override Asn1Object ToDLObject() {
		return this;
	}
}
