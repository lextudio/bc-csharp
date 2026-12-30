// What the C# library has in its ASN.1 classes and the Java one has not
using System;
using System.Collections.Generic;
using System.IO;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Asn1 {
	public partial class Asn1OutputStream : IDisposable {
		internal const int EncodingBer = 1, EncodingDL = 2, EncodingDer = 3;
		public static Asn1OutputStream Create(Stream output, string encoding, bool leaveOpen) => Create(leaveOpen ? new OpenStream(output) : output, encoding);
		public void Dispose() => Close();
		internal static void WriteIdentifier(Stream output, int flags, int tagNo) => WriteIdentifier(Org.BouncyCastle.Sharpen.OutputStream.From(output), flags, tagNo);
		internal static void WriteDL(Stream output, int length) => WriteDL(Org.BouncyCastle.Sharpen.OutputStream.From(output), length);
	}
	public partial class Asn1GeneralizedTime {
		public DateTime ToDateTime() => FromString(System.Text.Encoding.ASCII.GetString(contents));
	}
	public partial class Asn1UtcTime {
		public DateTime ToDateTime() => Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(GetAdjustedDate());
		public DateTime ToDateTime(int twoDigitYearMax) {
			var time = ToDateTime();
			int year = twoDigitYearMax / 100 * 100 + time.Year % 100;
			return time.AddYears((year > twoDigitYearMax ? year - 100 : year) - time.Year);
		}
	}
	public partial class DerInteger {
		public long LongPositiveValueExact => TryGetLongPositiveValueExact(out long value) ? value : throw new ArithmeticException("ASN.1 Integer out of positive long range");
		public bool TryGetIntValueExact(out int value) => Fits(Value, 31, false, out value);
		public bool TryGetIntPositiveValueExact(out int value) => Fits(Value, 31, true, out value);
		public bool TryGetLongValueExact(out long value) => FitsLong(Value, false, out value);
		public bool TryGetLongPositiveValueExact(out long value) => FitsLong(Value, true, out value);
		static bool Fits(Math.BigInteger x, int bits, bool positive, out int value) {
			bool fits = x.BitLength <= bits && !(positive && x.SignValue < 0);
			value = fits ? x.IntValue : 0;
			return fits;
		}
		static bool FitsLong(Math.BigInteger x, bool positive, out long value) {
			bool fits = x.BitLength <= 63 && !(positive && x.SignValue < 0);
			value = fits ? x.LongValue : 0;
			return fits;
		}
	}
	public partial class DerSequence {
		public static DerSequence FromCollection(IReadOnlyCollection<Asn1Encodable> elements) => elements.Count < 1 ? Empty : new DerSequence(System.Linq.Enumerable.ToArray(elements));
		public static DerSequence FromElement(Asn1Encodable element) => new(element);
		public static DerSequence FromElements(Asn1Encodable element1, Asn1Encodable element2) => new(element1, element2);
		public static DerSequence FromElements(Asn1Encodable[] elements) => elements.Length < 1 ? Empty : new DerSequence(elements);
		public static DerSequence FromVector(Asn1EncodableVector elementVector) => elementVector.Count < 1 ? Empty : new DerSequence(elementVector);
		public static DerSequence Map<T>(T[] ts, Func<T, Asn1Encodable> func) => ts.Length < 1 ? Empty : new DerSequence(Array.ConvertAll(ts, t => func(t)));
		public static DerSequence Map<T>(IReadOnlyCollection<T> c, Func<T, Asn1Encodable> func) => c.Count < 1 ? Empty : new DerSequence(CollectionUtilities.Map(c, func));
		public DerSequence(Asn1Encodable element1, Asn1Encodable element2, Asn1Encodable element3, params Asn1Encodable[] more) : this((Asn1Encodable[])[element1, element2, element3, .. more]) { }
	}
	public partial class DLSequence {
		public static new DLSequence FromCollection(IReadOnlyCollection<Asn1Encodable> elements) => elements.Count < 1 ? Empty : new DLSequence(System.Linq.Enumerable.ToArray(elements));
		public static new DLSequence FromElement(Asn1Encodable element) => new(element);
		public static new DLSequence FromVector(Asn1EncodableVector elementVector) => elementVector.Count < 1 ? Empty : new DLSequence(elementVector);
	}
	public partial class BerSequence {
		public static new BerSequence FromCollection(IReadOnlyCollection<Asn1Encodable> elements) => elements.Count < 1 ? Empty : new BerSequence(System.Linq.Enumerable.ToArray(elements));
		public static new BerSequence FromElement(Asn1Encodable element) => new(element);
		public static new BerSequence FromVector(Asn1EncodableVector elementVector) => elementVector.Count < 1 ? Empty : new BerSequence(elementVector);
	}
	public partial class DerSet {
		public static readonly DerSet Empty = new();
		public static DerSet FromCollection(IReadOnlyCollection<Asn1Encodable> elements) => elements.Count < 1 ? Empty : new DerSet(System.Linq.Enumerable.ToArray(elements));
		public static DerSet FromElement(Asn1Encodable element) => new(element);
		public static DerSet FromVector(Asn1EncodableVector elementVector) => elementVector.Count < 1 ? Empty : new DerSet(elementVector);
		public static DerSet Map<T>(T[] ts, Func<T, Asn1Encodable> func) => ts.Length < 1 ? Empty : new DerSet(Array.ConvertAll(ts, t => func(t)));
		public static DerSet Map<T>(IReadOnlyCollection<T> c, Func<T, Asn1Encodable> func) => c.Count < 1 ? Empty : new DerSet(CollectionUtilities.Map(c, func));
	}
	public partial class DLSet {
		public static new readonly DLSet Empty = new();
		public static new DLSet FromCollection(IReadOnlyCollection<Asn1Encodable> elements) => elements.Count < 1 ? Empty : new DLSet(System.Linq.Enumerable.ToArray(elements));
		public static new DLSet FromElement(Asn1Encodable element) => new(element);
		public static new DLSet FromVector(Asn1EncodableVector elementVector) => elementVector.Count < 1 ? Empty : new DLSet(elementVector);
		public static new DLSet Map<T>(T[] ts, Func<T, Asn1Encodable> func) => ts.Length < 1 ? Empty : new DLSet(Array.ConvertAll(ts, t => func(t)));
		public static new DLSet Map<T>(IReadOnlyCollection<T> c, Func<T, Asn1Encodable> func) => c.Count < 1 ? Empty : new DLSet(CollectionUtilities.Map(c, func));
	}
	public partial class BerSet {
		public static new readonly BerSet Empty = new();
		public static new BerSet FromCollection(IReadOnlyCollection<Asn1Encodable> elements) => elements.Count < 1 ? Empty : new BerSet(System.Linq.Enumerable.ToArray(elements));
		public static new BerSet FromElement(Asn1Encodable element) => new(element);
		public static new BerSet FromVector(Asn1EncodableVector elementVector) => elementVector.Count < 1 ? Empty : new BerSet(elementVector);
		public static new BerSet Map<T>(T[] ts, Func<T, Asn1Encodable> func) => ts.Length < 1 ? Empty : new BerSet(Array.ConvertAll(ts, t => func(t)));
		public static new BerSet Map<T>(IReadOnlyCollection<T> c, Func<T, Asn1Encodable> func) => c.Count < 1 ? Empty : new BerSet(CollectionUtilities.Map(c, func));
	}
}
namespace Org.BouncyCastle.Asn1.X509 {
	public partial class Time {
		public DateTime ToDateTime() => time is Asn1UtcTime utc ? utc.ToDateTime(2049) : ((Asn1GeneralizedTime)time).ToDateTime();
	}
}
namespace Org.BouncyCastle.Asn1.X509 {
	public partial class V2TbsCertListGenerator { public virtual void SetExtensions(X509Extensions extensions) => SetExtensions(Extensions.GetInstance(extensions)); }
}
