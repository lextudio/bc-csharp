using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class CertTemplateBuilder
    {

        /// <summary>Set the validity from optional start and end times.</summary>
        /// <param name="notBefore">The start of the validity period, or null.</param>
        /// <param name="notAfter">The end of the validity period, or null.</param>
        /// <returns>This builder.</returns>
        public virtual CertTemplateBuilder SetValidity(DateTime? notBefore, DateTime? notAfter) =>
            SetValidity(new OptionalValidity(CreateTime(notBefore), CreateTime(notAfter)));

        /// <summary>Set the subject public key info.</summary>
        /// <param name="spki">The subject public key info.</param>
        /// <returns>This builder.</returns>
        public virtual CertTemplateBuilder SetSubjectPublicKeyInfo(SubjectPublicKeyInfo spki)
        {
            publicKey = spki;
            return this;
        }

        private static Time CreateTime(DateTime? dateTime) => dateTime == null ? null : new Time(dateTime.Value);
    }
}
