namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using CborType = Org.BouncyCastle.Cbor.CborType;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Extension = Org.BouncyCastle.Asn1.X509.Extension;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using Longs = Org.BouncyCastle.Utilities.Longs;

/*
 * The C509 extensions field (Section 3.1.10 of draft-ietf-cose-cbor-encoded-cert-21):
 * <pre>
 * Extensions = [ * Extension ] / int
 * </pre>
 * An omitted X.509 extensions field is an empty CBOR array. When the only extension
 * present is an int-coded keyUsage, the array is elided and the field is a single
 * CBOR int whose absolute value is the keyUsage value and whose sign is the
 * criticality.
 */
public partial class C509Extensions {
	private readonly C509Extension[] extensions;

	internal C509Extensions(C509Extension[] extensions) {
		this.extensions = extensions;
	}

	/*
	 * Build the C509 form of a set of X.509 extensions. Extensions in the C509
	 * Extensions Registry whose values the specific CBOR encodings of Section 3.3 can
	 * faithfully represent use the int-coded form; everything else is carried in the
	 * generic ~oid form. Passing null (an absent X.509 extensions field) yields an
	 * empty extension list.
	 */
	public static C509Extensions FromX509Extensions(Extensions x509Extensions) {
		try {
			return FromX509Extensions(false, x509Extensions);
		}
		catch (System.IO.IOException e) {
			// only a stand-in extension can fail, and there are none outside the native form
			throw Exceptions.IllegalStateException(e.Message, e);
		}
	}

	/*
	 * Build the C509 form of a set of extensions, writing an extension under a
	 * stand-in object identifier as the unregistered int it represents when the
	 * extensions are for a natively signed structure (see {@link C509UnregisteredCodes}).
	 *
	 * @throws IOException if a stand-in extension is malformed.
	 */
	internal static C509Extensions FromX509Extensions(bool nativeForm, Extensions x509Extensions) {
		if (x509Extensions == null) {
			return new C509Extensions(new C509Extension[0]);
		}
		DerObjectIdentifier[] oids = x509Extensions.ExtensionOids;
		C509Extension[] result = new C509Extension[oids.Length];
		for (int i = 0; i != oids.Length; i++) {
			Extension ext = x509Extensions.GetExtension(oids[i]);
			byte[] extnValue = ext.ExtnValue.GetOctets();
			bool critical = ext.Critical;
			long? registryValue = C509ExtensionType.GetValue(oids[i]);
			byte[] cborValue = null;
			if (registryValue == null && nativeForm) {
				long? code = C509UnregisteredCodes.CodeOf(C509UnregisteredCodes.EXTENSION, oids[i]);
				if (code != null) {
					if (code.LongValue() < 1 || C509ExtensionType.GetOID(code.LongValue()) != null) {
						throw new System.IO.IOException("C509 unregistered code identifier " + oids[i] + " does not name an unregistered extension value");
					}
					// the value is the CBOR item itself
					CheckSingleItem(extnValue);
					result[i] = new C509Extension(code, oids[i], critical, extnValue, extnValue);
					continue;
				}
			}
			if (registryValue != null) {
				cborValue = C509ExtensionValueCodec.EncodeValue(nativeForm, registryValue.IntValue(), extnValue);
				if (cborValue != null && !DecodesBackTo(nativeForm, registryValue.IntValue(), cborValue, extnValue)) {
					// the specific encoding does not reproduce this exact DER; use the
					// generic form so the extension still converts faithfully
					cborValue = null;
				}
			}
			if (cborValue != null) {
				result[i] = new C509Extension(registryValue, oids[i], critical, cborValue, extnValue);
			}
			else {
				result[i] = new C509Extension(null, oids[i], critical, null, extnValue);
			}
		}
		return new C509Extensions(result);
	}

	private static void CheckSingleItem(byte[] cborValue) {
		CborDecoder @in = new CborDecoder(cborValue);
		@in.ReadEncodedItem();
		@in.ExpectEnd();
	}

	private static bool DecodesBackTo(bool nativeForm, int registryValue, byte[] cborValue, byte[] extnValue) {
		try {
			CborDecoder @in = new CborDecoder(cborValue);
			byte[] der = C509ExtensionValueCodec.DecodeValue(nativeForm, registryValue, @in);
			@in.ExpectEnd();
			return Arrays.AreEqual(der, extnValue);
		}
		catch (System.IO.IOException e) {
			return false;
		}
	}

	/*
	 * Parse the extensions field.
	 *
	 * @param nativeForm true if the field is part of a natively signed structure, where
	 *        an unregistered code is read as its stand-in.
	 */
	internal static C509Extensions Parse(bool nativeForm, CborDecoder @in) {
		int major = @in.PeekMajorType();
		if (major == CborType.UNSIGNED_INTEGER || major == CborType.NEGATIVE_INTEGER) {
			// single keyUsage extension compacted to one int
			long value = @in.ReadInteger();
			bool critical = value < 0;
			long keyUsage = critical ? -value : value;
			if (keyUsage < 0) {
				throw new System.IO.IOException("C509 keyUsage value out of range: " + value);
			}
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			(new CborEncoder(bOut)).WriteUnsignedInteger(keyUsage);
			byte[] cborValue = bOut.ToByteArray();
			return new C509Extensions(new C509Extension[] { BuildRegistered(nativeForm, C509ExtensionType.KEY_USAGE, critical, cborValue) });
		}
		int count = @in.ReadArrayHeader();
		if ((count & 1) != 0) {
			throw new System.IO.IOException("C509 Extensions array must hold (extensionID, extensionValue) pairs");
		}
		C509Extension[] extensions = new C509Extension[count / 2];
		for (int i = 0; i != extensions.Length; i++) {
			extensions[i] = ParseExtension(nativeForm, @in);
		}
		if (extensions.Length == 1 && extensions[0].GetRegistryValue() != null && extensions[0].GetRegistryValue().LongValue() == C509ExtensionType.KEY_USAGE) {
			// re-encoding applies the int compaction of Section 3.1.10, so an
			// uncompacted single keyUsage would not round-trip; the only shape the
			// compaction cannot carry is a critical keyUsage of value 0
			long keyUsage = (new CborDecoder(extensions[0].GetCborValue())).ReadUnsignedInteger();
			if (keyUsage != 0 || !extensions[0].IsCritical()) {
				throw new System.IO.IOException("single keyUsage extension must use its compacted int encoding");
			}
		}
		return new C509Extensions(extensions);
	}

	private static C509Extension ParseExtension(bool nativeForm, CborDecoder @in) {
		int major = @in.PeekMajorType();
		if (major == CborType.UNSIGNED_INTEGER || major == CborType.NEGATIVE_INTEGER) {
			long idValue = @in.ReadInteger();
			bool critical = idValue < 0;
			long registryValue = critical ? -idValue : idValue;
			if (registryValue == 0) {
				throw new System.IO.IOException("C509 extensionID cannot be 0");
			}
			if (registryValue < 0) {
				// only -2^63 survives negation, and the registry range is 1 to 2^63 - 1 (Section 8.8)
				throw new System.IO.IOException("C509 extensionID out of range: " + idValue);
			}
			byte[] cborValue = @in.ReadEncodedItem();
			return BuildRegistered(nativeForm, registryValue, critical, cborValue);
		}
		if (major == CborType.BYTE_STRING) {
			DerObjectIdentifier oid = C509Oids.FromContents(@in.ReadByteString());
			C509UnregisteredCodes.CheckNotStandIn(nativeForm, oid);
			bool critical = false;
			byte[] extnValue;
			if (@in.PeekMajorType() == CborType.ARRAY) {
				int count = @in.ReadArrayHeader();
				if (count != 1) {
					throw new System.IO.IOException("C509 critical extension array must hold exactly one byte string");
				}
				critical = true;
				extnValue = @in.ReadByteString();
			}
			else {
				extnValue = @in.ReadByteString();
			}
			return new C509Extension(null, oid, critical, null, extnValue);
		}
		throw new System.IO.IOException("C509 extensionID expected, found major type " + major);
	}

	private static C509Extension BuildRegistered(bool nativeForm, long registryValue, bool critical, byte[] cborValue) {
		DerObjectIdentifier oid = C509ExtensionType.GetOID(registryValue);
		if (oid == null) {
			if (!nativeForm) {
				throw new System.IO.IOException("unknown C509 extension value: " + registryValue);
			}
			// an unregistered extension: the value is carried as the CBOR item it is
			return new C509Extension(Longs.ValueOf(registryValue), C509UnregisteredCodes.ToOID(C509UnregisteredCodes.EXTENSION, registryValue), critical, cborValue, cborValue);
		}
		CborDecoder valueIn = new CborDecoder(cborValue);
		// registered values are all small, so the narrowing is exact
		byte[] extnValue = C509ExtensionValueCodec.DecodeValue(nativeForm, (int)registryValue, valueIn);
		valueIn.ExpectEnd();
		return new C509Extension(Longs.ValueOf(registryValue), oid, critical, cborValue, extnValue);
	}

	internal virtual void EncodeTo(CborEncoder @out) {
		// single int-coded keyUsage collapses to one int (unless the value is 0 and
		// the extension critical, where the sign cannot be carried)
		if (extensions.Length == 1 && extensions[0].GetRegistryValue() != null && extensions[0].GetRegistryValue().LongValue() == C509ExtensionType.KEY_USAGE) {
			long keyUsage = (new CborDecoder(extensions[0].GetCborValue())).ReadUnsignedInteger();
			if (keyUsage != 0 || !extensions[0].IsCritical()) {
				@out.WriteInteger(extensions[0].IsCritical() ? -keyUsage : keyUsage);
				return;
			}
		}
		@out.WriteArrayHeader(2 * extensions.Length);
		for (int i = 0; i != extensions.Length; i++) {
			C509Extension ext = extensions[i];
			if (ext.GetRegistryValue() != null) {
				long id = ext.GetRegistryValue().LongValue();
				@out.WriteInteger(ext.IsCritical() ? -id : id);
				@out.WriteEncoded(ext.GetCborValue());
			}
			else {
				@out.WriteByteString(C509Oids.ToContents(ext.GetExtnId()));
				if (ext.IsCritical()) {
					@out.WriteArrayHeader(1);
				}
				@out.WriteByteString(ext.GetExtnValue());
			}
		}
	}

	/*
	 * Return the number of extensions.
	 */
	public virtual int Size() {
		return extensions.Length;
	}

	/*
	 * Return the extension at the given index, in certificate order.
	 */
	public virtual C509Extension GetExtension(int index) {
		return extensions[index];
	}

	/*
	 * Return the X.509 view of the extensions, or null when there are none (an
	 * omitted X.509 extensions field).
	 */
	public virtual Extensions ToX509Extensions() {
		if (extensions.Length == 0) {
			return null;
		}
		Extension[] result = new Extension[extensions.Length];
		for (int i = 0; i != extensions.Length; i++) {
			result[i] = new Extension(extensions[i].GetExtnId(), extensions[i].IsCritical(), extensions[i].GetExtnValue());
		}
		return new Extensions(result);
	}
}
