using System;
using System.Text;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class DistributionPointName
    {

        /// <summary>Return an <see cref="DistributionPointName"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="DistributionPointName"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DistributionPointName GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DistributionPointName distributionPointName)
                return distributionPointName;

            Asn1TaggedObject taggedObject = Asn1TaggedObject.GetOptional(element);
            if (taggedObject != null)
            {
                Asn1Encodable baseObject = GetOptionalBaseObject(taggedObject);
                if (baseObject != null)
                    return new DistributionPointName(taggedObject.TagNo, baseObject);
            }

            return null;
        }

        private static Asn1Encodable GetOptionalBaseObject(Asn1TaggedObject taggedObject)
        {
            if (taggedObject.HasContextTag())
            {
                switch (taggedObject.TagNo)
                {
                case FullName:
                    return GeneralNames.GetTagged(taggedObject, false);
                case NameRelativeToCrlIssuer:
                    return Asn1Set.GetTagged(taggedObject, false);
                }
            }
            return null;
        }

        /// <summary>Gets the point type.</summary>
        [Obsolete("Use 'Type' instead")]
        public int PointType => type;

        private void AppendObject(StringBuilder buf, string name, string val)
        {
            string indent = "    ";
            buf.Append(indent);
            buf.Append(name);
            buf.AppendLine(":");
            buf.Append(indent);
            buf.Append(indent);
            buf.Append(val);
            buf.AppendLine();
        }
    }
}
