using System;
using System.Globalization;
using System.Text;

using Org.BouncyCastle.Utilities;

using NetUtils = Org.BouncyCastle.Utilities.Net;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class GeneralName
    {

        /// <summary>Return an <see cref="GeneralName"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="GeneralName"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static GeneralName GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is GeneralName generalName)
                return generalName;

            Asn1TaggedObject taggedObject = Asn1TaggedObject.GetOptional(element);
            if (taggedObject != null)
            {
                Asn1Encodable baseObject = GetOptionalBaseObject(taggedObject);
                if (baseObject != null)
                    return new GeneralName(taggedObject.TagNo, baseObject);
            }

            return null;
        }

        /// <summary>Return an <see cref="GeneralName"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="GeneralName"/>.</returns>
        public static GeneralName GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);

        private static Asn1Encodable GetOptionalBaseObject(Asn1TaggedObject taggedObject)
        {
            if (taggedObject.HasContextTag())
            {
                switch (taggedObject.TagNo)
                {
                case EdiPartyName:
                    // TODO[api] Actually return EdiPartyName instead of only using it for validation
                    //return Asn1.X509.EdiPartyName.GetTagged(taggedObject, false);
                    var seq = Asn1Sequence.GetTagged(taggedObject, false);
                    Asn1.X509.EdiPartyName.GetInstance(seq);
                    return seq;

                case OtherName:
                case X400Address:
                    return Asn1Sequence.GetTagged(taggedObject, false);

                case DnsName:
                case Rfc822Name:
                case UniformResourceIdentifier:
                    return DerIA5String.GetTagged(taggedObject, false);

                case DirectoryName:
                    // CHOICE so explicit
                    return X509Name.GetTagged(taggedObject, true);

                case IPAddress:
                    return Asn1OctetString.GetTagged(taggedObject, false);

                case RegisteredID:
                    return DerObjectIdentifier.GetTagged(taggedObject, false);
                }
            }
            return null;
        }

        private static int[] ParseIPv6Mask(string mask)
        {
            int[] res = new int[8];

            int bits = int.Parse(mask), resPos = 0;
            while (bits >= 16)
            {
                res[resPos++] = ushort.MaxValue;
                bits -= 16;
            }
            if (bits > 0)
            {
                res[resPos] = (ushort.MaxValue >> bits) ^ 0xFFFF;
            }

            return res;
        }
    }
}
