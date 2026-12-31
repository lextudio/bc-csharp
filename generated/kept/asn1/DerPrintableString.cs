using System;
using System.IO;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class DerPrintableString
    {
        internal class Meta : Asn1UniversalType
        {
            internal static readonly Asn1UniversalType Instance = new Meta();

            private Meta() : base(typeof(DerPrintableString), Asn1Tags.PrintableString) {}

            internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString)
            {
                return CreatePrimitive(octetString.GetOctets());
            }
        }

        /**
         * return a printable string from the passed in object.
         *
         * @exception ArgumentException if the object cannot be converted.
         */
        public static DerPrintableString GetInstance(object obj)
        {
            if (obj == null)
                return null;

            if (obj is DerPrintableString derPrintableString)
                return derPrintableString;

            if (obj is IAsn1Convertible asn1Convertible)
            {
                if (!(obj is Asn1Object) && asn1Convertible.ToAsn1Object() is DerPrintableString converted)
                    return converted;
            }
            else if (obj is byte[] bytes)
            {
                try
                {
                    return (DerPrintableString)Meta.Instance.FromByteArray(bytes);
                }
                catch (IOException e)
                {
                    throw new ArgumentException("failed to construct printable string from byte[]", nameof(obj), e);
                }
            }

            throw new ArgumentException("illegal object in GetInstance: " + Platform.GetTypeName(obj), nameof(obj));
        }

        /**
         * return a printable string from a tagged object.
         *
         * @param taggedObject the tagged object holding the object we want
         * @param declaredExplicit true if the object is meant to be explicitly tagged false otherwise.
         * @exception ArgumentException if the tagged object cannot be converted.
         */
        public static DerPrintableString GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return (DerPrintableString)Meta.Instance.GetContextTagged(taggedObject, declaredExplicit);
        }

        /// <summary>Return an <see cref="DerPrintableString"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="DerPrintableString"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DerPrintableString GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DerPrintableString existing)
                return existing;

            return null;
        }

        /// <summary>Return an <see cref="DerPrintableString"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DerPrintableString"/>.</returns>
        public static DerPrintableString GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return (DerPrintableString)Meta.Instance.GetTagged(taggedObject, declaredExplicit);
        }

        /// <summary>Create a new <see cref="DerPrintableString"/>.</summary>
        /// <param name="contents">The contents.</param>
        public DerPrintableString(byte[] contents)
            : this(contents, true)
        {
        }

        /// <inheritdoc/>
        public override string String {
        	get {
	            return Strings.FromAsciiByteArray(contents);
	        }
        }

        /**
         * return true if the passed in String can be represented without
         * loss as a PrintableString, false otherwise.
         *
         * @return true if in printable set, false otherwise.
         */
        public static bool IsPrintableString(string str)
        {
            foreach (char ch in str)
            {
                if (ch > 0x007f)
                    return false;

                if (char.IsLetterOrDigit(ch))
                    continue;

                //if (char.IsPunctuation(ch))
                //    continue;

                switch (ch)
                {
                case ' ':
                case '\'':
                case '(':
                case ')':
                case '+':
                case '-':
                case '.':
                case ':':
                case '=':
                case '?':
                case '/':
                case ',':
                    continue;
                }

                return false;
            }

            return true;
        }

        internal static DerPrintableString CreatePrimitive(byte[] contents)
        {
            return new DerPrintableString(contents, false);
        }
    }
}
