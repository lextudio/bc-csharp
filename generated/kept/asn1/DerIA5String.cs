using System;
using System.IO;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class DerIA5String
    {
        internal class Meta : Asn1UniversalType
        {
            internal static readonly Asn1UniversalType Instance = new Meta();

            private Meta() : base(typeof(DerIA5String), Asn1Tags.IA5String) {}

            internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString)
            {
                return CreatePrimitive(octetString.GetOctets());
            }
        }

        /**
         * return an IA5 string from the passed in object
         *
         * @exception ArgumentException if the object cannot be converted.
         */
        public static DerIA5String GetInstance(object obj)
        {
            if (obj == null)
                return null;

            if (obj is DerIA5String derIA5String)
                return derIA5String;

            if (obj is IAsn1Convertible asn1Convertible)
            {
                if (!(obj is Asn1Object) && asn1Convertible.ToAsn1Object() is DerIA5String converted)
                    return converted;
            }
            else if (obj is byte[] bytes)
            {
                try
                {
                    return (DerIA5String)Meta.Instance.FromByteArray(bytes);
                }
                catch (IOException e)
                {
                    throw new ArgumentException("failed to construct IA5 string from byte[]", nameof(obj), e);
                }
            }

            throw new ArgumentException("illegal object in GetInstance: " + Platform.GetTypeName(obj), nameof(obj));
        }

        /**
         * return an IA5 string from a tagged object.
         *
         * @param taggedObject the tagged object holding the object we want
         * @param declaredExplicit true if the object is meant to be explicitly tagged false otherwise.
         * @exception ArgumentException if the tagged object cannot be converted.
         */
        public static DerIA5String GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return (DerIA5String)Meta.Instance.GetContextTagged(taggedObject, declaredExplicit);
        }

        /// <summary>Return an <see cref="DerIA5String"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="DerIA5String"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DerIA5String GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DerIA5String existing)
                return existing;

            return null;
        }

        /// <summary>Return an <see cref="DerIA5String"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DerIA5String"/>.</returns>
        public static DerIA5String GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return (DerIA5String)Meta.Instance.GetTagged(taggedObject, declaredExplicit);
        }

        /// <summary>Create a new <see cref="DerIA5String"/>.</summary>
        /// <param name="contents">The contents.</param>
        public DerIA5String(byte[] contents)
            : this(contents, true)
        {
        }

        /// <inheritdoc/>
        public override string String {
        	get {
	            return Strings.FromAsciiByteArray(contents);
	        }
        }

        /// <summary>
        /// Return <c>true</c> if the passed in string can be represented without loss as an IA5String, <c>false</c>
        /// otherwise.
        /// </summary>
        /// <param name="str">The string to check.</param>
        /// <returns><c>true</c> if character set in IA5String set, <c>false</c> false otherwise.</returns>
        public static bool IsIA5String(string str) => Strings.IsValidAscii(str);

        internal static DerIA5String CreatePrimitive(byte[] contents)
        {
            return new DerIA5String(contents, false);
        }
    }
}
