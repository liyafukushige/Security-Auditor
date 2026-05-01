#!/usr/bin/env python3
"""
AWS IAM Security Auditor
Scans AWS accounts for IAM security misconfigurations
"""

import boto3
import json
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any
from botocore.exceptions import ClientError, NoCredentialsError
import argparse
from dataclasses import dataclass, asdict


@dataclass
class Finding:
    """Represents a security finding"""
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    title: str
    description: str
    resource: str
    recommendation: str
    category: str


class IAMSecurityAuditor:
    """Main auditor class for IAM security checks"""
    
    def __init__(self, profile: str = None, region: str = 'us-east-1'):
        """Initialize AWS clients"""
        try:
            session = boto3.Session(profile_name=profile, region_name=region)
            self.iam_client = session.client('iam')
            self.cloudtrail_client = session.client('cloudtrail', region_name=region)
            self.sts_client = session.client('sts')
            self.findings: List[Finding] = []
            self.account_id = self.sts_client.get_caller_identity()['Account']
            print(f"✓ Connected to AWS Account: {self.account_id}")
        except NoCredentialsError:
            print("❌ ERROR: No AWS credentials found. Configure with 'aws configure'")
            raise
        except Exception as e:
            print(f"❌ ERROR: Failed to connect to AWS: {e}")
            raise
    
    def add_finding(self, severity: str, title: str, description: str, 
                   resource: str, recommendation: str, category: str):
        """Add a finding to the results"""
        self.findings.append(Finding(
            severity=severity,
            title=title,
            description=description,
            resource=resource,
            recommendation=recommendation,
            category=category
        ))
    
    def check_mfa_enabled(self):
        """Check if users have MFA enabled"""
        print("\n[1/10] Checking MFA status...")
        try:
            users = self.iam_client.list_users()['Users']
            
            for user in users:
                username = user['UserName']
                mfa_devices = self.iam_client.list_mfa_devices(UserName=username)
                
                if not mfa_devices['MFADevices']:
                    self.add_finding(
                        severity='HIGH',
                        title='User without MFA',
                        description=f'IAM user does not have MFA enabled',
                        resource=username,
                        recommendation='Enable MFA: IAM Console → Users → Security credentials → Assign MFA device',
                        category='IAM'
                    )
        except ClientError as e:
            print(f"  ⚠ Error checking MFA: {e}")
    
    def check_root_account_usage(self):
        """Check if root account has been used recently"""
        print("[2/10] Checking root account usage...")
        try:
            # Check if root has access keys
            summary = self.iam_client.get_account_summary()
            if summary['SummaryMap'].get('AccountAccessKeysPresent', 0) > 0:
                self.add_finding(
                    severity='CRITICAL',
                    title='Root account has access keys',
                    description='Root account should not have programmatic access keys',
                    resource='Root Account',
                    recommendation='Delete root access keys immediately: IAM Console → Security Credentials',
                    category='IAM'
                )
            
            # Check root MFA
            if summary['SummaryMap'].get('AccountMFAEnabled', 0) == 0:
                self.add_finding(
                    severity='CRITICAL',
                    title='Root account MFA not enabled',
                    description='Root account does not have MFA protection',
                    resource='Root Account',
                    recommendation='Enable MFA for root: AWS Console → Account → Security Credentials',
                    category='IAM'
                )
        except ClientError as e:
            print(f"  ⚠ Error checking root account: {e}")
    
    def check_old_access_keys(self):
        """Check for access keys older than 90 days"""
        print("[3/10] Checking access key age...")
        try:
            users = self.iam_client.list_users()['Users']
            threshold = datetime.now(timezone.utc) - timedelta(days=90)
            
            for user in users:
                username = user['UserName']
                keys = self.iam_client.list_access_keys(UserName=username)
                
                for key in keys['AccessKeyMetadata']:
                    key_age = (datetime.now(timezone.utc) - key['CreateDate']).days
                    
                    if key['CreateDate'] < threshold:
                        severity = 'HIGH' if key_age > 180 else 'MEDIUM'
                        self.add_finding(
                            severity=severity,
                            title='Old access key detected',
                            description=f'Access key is {key_age} days old (recommended: rotate every 90 days)',
                            resource=f"{username} / {key['AccessKeyId']}",
                            recommendation='Rotate access key: Create new key → Update applications → Delete old key',
                            category='IAM'
                        )
        except ClientError as e:
            print(f"  ⚠ Error checking access keys: {e}")
    
    def check_unused_credentials(self):
        """Check for users who haven't logged in or used keys in 90+ days"""
        print("[4/10] Checking for unused credentials...")
        try:
            users = self.iam_client.list_users()['Users']
            threshold = datetime.now(timezone.utc) - timedelta(days=90)
            
            for user in users:
                username = user['UserName']
                
                # Check password last used
                if 'PasswordLastUsed' in user:
                    if user['PasswordLastUsed'] < threshold:
                        days_inactive = (datetime.now(timezone.utc) - user['PasswordLastUsed']).days
                        self.add_finding(
                            severity='MEDIUM',
                            title='Inactive user account',
                            description=f'User has not logged in for {days_inactive} days',
                            resource=username,
                            recommendation='Review and delete unused account if no longer needed',
                            category='IAM'
                        )
                
                # Check access key usage
                keys = self.iam_client.list_access_keys(UserName=username)
                for key in keys['AccessKeyMetadata']:
                    key_id = key['AccessKeyId']
                    last_used = self.iam_client.get_access_key_last_used(AccessKeyId=key_id)
                    
                    if 'LastUsedDate' in last_used['AccessKeyLastUsed']:
                        last_used_date = last_used['AccessKeyLastUsed']['LastUsedDate']
                        if last_used_date < threshold:
                            days_unused = (datetime.now(timezone.utc) - last_used_date).days
                            self.add_finding(
                                severity='MEDIUM',
                                title='Unused access key',
                                description=f'Access key not used in {days_unused} days',
                                resource=f"{username} / {key_id}",
                                recommendation='Delete unused access key if no longer needed',
                                category='IAM'
                            )
        except ClientError as e:
            print(f"  ⚠ Error checking credential usage: {e}")
    
    def check_wildcard_policies(self):
        """Check for overly permissive policies with wildcards"""
        print("[5/10] Checking for wildcard policies...")
        try:
            # Check customer managed policies
            policies = self.iam_client.list_policies(Scope='Local')['Policies']
            
            for policy in policies:
                policy_arn = policy['Arn']
                policy_name = policy['PolicyName']
                
                # Get policy document
                version = self.iam_client.get_policy_version(
                    PolicyArn=policy_arn,
                    VersionId=policy['DefaultVersionId']
                )
                
                policy_doc = version['PolicyVersion']['Document']
                
                # Check for dangerous wildcards
                for statement in policy_doc.get('Statement', []):
                    if statement.get('Effect') == 'Allow':
                        actions = statement.get('Action', [])
                        resources = statement.get('Resource', [])
                        
                        # Convert to list if string
                        if isinstance(actions, str):
                            actions = [actions]
                        if isinstance(resources, str):
                            resources = [resources]
                        
                        # Check for Action: *
                        if '*' in actions:
                            self.add_finding(
                                severity='HIGH',
                                title='Wildcard action in policy',
                                description='Policy allows all actions (*) which violates least privilege',
                                resource=policy_name,
                                recommendation='Specify explicit actions instead of using wildcards',
                                category='IAM'
                            )
                        
                        # Check for Resource: *
                        if '*' in resources and '*' in actions:
                            self.add_finding(
                                severity='CRITICAL',
                                title='Full wildcard permissions',
                                description='Policy allows all actions on all resources (*:*)',
                                resource=policy_name,
                                recommendation='Apply least privilege principle - restrict actions and resources',
                                category='IAM'
                            )
        except ClientError as e:
            print(f"  ⚠ Error checking policies: {e}")
    
    def check_password_policy(self):
        """Check account password policy"""
        print("[6/10] Checking password policy...")
        try:
            policy = self.iam_client.get_account_password_policy()['PasswordPolicy']
            
            # Check minimum password length
            if policy.get('MinimumPasswordLength', 0) < 14:
                self.add_finding(
                    severity='MEDIUM',
                    title='Weak password length requirement',
                    description=f'Minimum password length is {policy.get("MinimumPasswordLength", 0)} (recommended: 14+)',
                    resource='Account Password Policy',
                    recommendation='Update password policy: IAM Console → Account settings → Password policy',
                    category='IAM'
                )
            
            # Check password expiration
            if not policy.get('ExpirePasswords', False):
                self.add_finding(
                    severity='LOW',
                    title='Passwords do not expire',
                    description='Password expiration is not enforced',
                    resource='Account Password Policy',
                    recommendation='Enable password expiration (90-180 days recommended)',
                    category='IAM'
                )
            
            # Check complexity requirements
            if not policy.get('RequireUppercaseCharacters', False):
                self.add_finding(
                    severity='LOW',
                    title='Password policy missing uppercase requirement',
                    description='Passwords not required to contain uppercase letters',
                    resource='Account Password Policy',
                    recommendation='Enable uppercase character requirement',
                    category='IAM'
                )
                
        except ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchEntity':
                self.add_finding(
                    severity='HIGH',
                    title='No password policy configured',
                    description='Account has no password policy set',
                    resource='Account Password Policy',
                    recommendation='Create a strong password policy: IAM Console → Account settings',
                    category='IAM'
                )
            else:
                print(f"  ⚠ Error checking password policy: {e}")
    
    def check_inline_policies(self):
        """Check for inline policies (best practice is managed policies)"""
        print("[7/10] Checking for inline policies...")
        try:
            users = self.iam_client.list_users()['Users']
            
            for user in users:
                username = user['UserName']
                inline_policies = self.iam_client.list_user_policies(UserName=username)
                
                if inline_policies['PolicyNames']:
                    self.add_finding(
                        severity='LOW',
                        title='Inline policy detected',
                        description=f'User has {len(inline_policies["PolicyNames"])} inline policies (managed policies recommended)',
                        resource=username,
                        recommendation='Convert inline policies to managed policies for better reusability',
                        category='IAM'
                    )
            
            # Check roles
            roles = self.iam_client.list_roles()['Roles']
            for role in roles:
                rolename = role['RoleName']
                inline_policies = self.iam_client.list_role_policies(RoleName=rolename)
                
                if inline_policies['PolicyNames']:
                    self.add_finding(
                        severity='LOW',
                        title='Inline policy on role',
                        description=f'Role has {len(inline_policies["PolicyNames"])} inline policies',
                        resource=rolename,
                        recommendation='Use managed policies instead of inline policies',
                        category='IAM'
                    )
        except ClientError as e:
            print(f"  ⚠ Error checking inline policies: {e}")
    
    def check_admin_users(self):
        """Check for users with administrative access"""
        print("[8/10] Checking for admin users...")
        try:
            users = self.iam_client.list_users()['Users']
            admin_policy_arn = 'arn:aws:iam::aws:policy/AdministratorAccess'
            
            for user in users:
                username = user['UserName']
                
                # Check attached policies
                attached = self.iam_client.list_attached_user_policies(UserName=username)
                for policy in attached['AttachedPolicies']:
                    if policy['PolicyArn'] == admin_policy_arn:
                        self.add_finding(
                            severity='MEDIUM',
                            title='User has administrator access',
                            description='User has full AdministratorAccess policy attached',
                            resource=username,
                            recommendation='Review if admin access is necessary. Consider using roles with temporary credentials instead',
                            category='IAM'
                        )
                
                # Check group memberships
                groups = self.iam_client.list_groups_for_user(UserName=username)
                for group in groups['Groups']:
                    group_policies = self.iam_client.list_attached_group_policies(
                        GroupName=group['GroupName']
                    )
                    for policy in group_policies['AttachedPolicies']:
                        if policy['PolicyArn'] == admin_policy_arn:
                            self.add_finding(
                                severity='MEDIUM',
                                title='User in admin group',
                                description=f'User is member of group "{group["GroupName"]}" with admin access',
                                resource=username,
                                recommendation='Review group membership and consider least privilege',
                                category='IAM'
                            )
        except ClientError as e:
            print(f"  ⚠ Error checking admin users: {e}")
    
    def check_cross_account_roles(self):
        """Check for cross-account role trusts"""
        print("[9/10] Checking cross-account roles...")
        try:
            roles = self.iam_client.list_roles()['Roles']
            
            for role in roles:
                trust_policy = role['AssumeRolePolicyDocument']
                
                for statement in trust_policy.get('Statement', []):
                    principal = statement.get('Principal', {})
                    
                    # Check for AWS account principals
                    if 'AWS' in principal:
                        accounts = principal['AWS']
                        if isinstance(accounts, str):
                            accounts = [accounts]
                        
                        for account in accounts:
                            # Check if it's an external account
                            if ':' in account:
                                account_id = account.split(':')[4]
                                if account_id != self.account_id:
                                    self.add_finding(
                                        severity='MEDIUM',
                                        title='Cross-account role trust',
                                        description=f'Role trusts external account: {account_id}',
                                        resource=role['RoleName'],
                                        recommendation='Review cross-account access. Ensure external ID is used for security',
                                        category='IAM'
                                    )
        except ClientError as e:
            print(f"  ⚠ Error checking cross-account roles: {e}")
    
    def check_unused_roles(self):
        """Check for roles that haven't been used recently"""
        print("[10/10] Checking for unused roles...")
        try:
            roles = self.iam_client.list_roles()['Roles']
            threshold = datetime.now(timezone.utc) - timedelta(days=90)
            
            for role in roles:
                rolename = role['RoleName']
                
                # Skip AWS service roles
                if rolename.startswith('AWS') or rolename.startswith('aws-'):
                    continue
                
                if 'RoleLastUsed' in role and 'LastUsedDate' in role['RoleLastUsed']:
                    last_used = role['RoleLastUsed']['LastUsedDate']
                    
                    if last_used < threshold:
                        days_unused = (datetime.now(timezone.utc) - last_used).days
                        self.add_finding(
                            severity='LOW',
                            title='Unused IAM role',
                            description=f'Role has not been used in {days_unused} days',
                            resource=rolename,
                            recommendation='Delete unused role if no longer needed',
                            category='IAM'
                        )
        except ClientError as e:
            print(f"  ⚠ Error checking unused roles: {e}")
    
    def calculate_security_score(self) -> int:
        """Calculate security score based on findings (0-100)"""
        if not self.findings:
            return 100
        
        # Severity weights
        weights = {
            'CRITICAL': 20,
            'HIGH': 10,
            'MEDIUM': 5,
            'LOW': 2
        }
        
        # Calculate penalty
        total_penalty = sum(weights.get(f.severity, 0) for f in self.findings)
        
        # Cap at 0
        score = max(0, 100 - total_penalty)
        return score
    
    def run_all_checks(self):
        """Run all security checks"""
        print("\n" + "="*60)
        print("🔍 AWS IAM Security Audit Starting...")
        print("="*60)
        
        self.check_mfa_enabled()
        self.check_root_account_usage()
        self.check_old_access_keys()
        self.check_unused_credentials()
        self.check_wildcard_policies()
        self.check_password_policy()
        self.check_inline_policies()
        self.check_admin_users()
        self.check_cross_account_roles()
        self.check_unused_roles()
        
        print("\n✓ Audit complete!")
    
    def get_results_summary(self) -> Dict[str, Any]:
        """Get summary of findings"""
        severity_counts = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0
        }
        
        for finding in self.findings:
            severity_counts[finding.severity] += 1
        
        return {
            'account_id': self.account_id,
            'scan_time': datetime.now().isoformat(),
            'security_score': self.calculate_security_score(),
            'total_findings': len(self.findings),
            'severity_breakdown': severity_counts,
            'findings': [asdict(f) for f in self.findings]
        }
    
    def print_results(self):
        """Print results to console"""
        results = self.get_results_summary()
        score = results['security_score']
        
        print("\n" + "="*60)
        print("📊 AUDIT RESULTS")
        print("="*60)
        print(f"\n🎯 Security Score: {score}/100")
        
        if score >= 90:
            print("   Status: ✅ EXCELLENT")
        elif score >= 70:
            print("   Status: ⚠️  GOOD (Some issues found)")
        elif score >= 50:
            print("   Status: ⚠️  NEEDS IMPROVEMENT")
        else:
            print("   Status: ❌ CRITICAL (Immediate action required)")
        
        print(f"\n📈 Total Findings: {results['total_findings']}")
        print(f"   🔴 CRITICAL: {results['severity_breakdown']['CRITICAL']}")
        print(f"   🟠 HIGH:     {results['severity_breakdown']['HIGH']}")
        print(f"   🟡 MEDIUM:   {results['severity_breakdown']['MEDIUM']}")
        print(f"   🟢 LOW:      {results['severity_breakdown']['LOW']}")
        
        if self.findings:
            print("\n" + "="*60)
            print("🔍 DETAILED FINDINGS")
            print("="*60)
            
            # Group by severity
            for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                severity_findings = [f for f in self.findings if f.severity == severity]
                
                if severity_findings:
                    print(f"\n[{severity}]")
                    for i, finding in enumerate(severity_findings, 1):
                        print(f"\n  {i}. {finding.title}")
                        print(f"     Resource: {finding.resource}")
                        print(f"     Issue: {finding.description}")
                        print(f"     Fix: {finding.recommendation}")
        
        print("\n" + "="*60)
    
    def export_json(self, filename: str = 'iam_audit_results.json'):
        """Export results to JSON file"""
        results = self.get_results_summary()
        
        with open(filename, 'w') as f:
            json.dump(results, f, indent=2)
        
        print(f"\n💾 Results exported to: {filename}")


def main():
    parser = argparse.ArgumentParser(
        description='AWS IAM Security Auditor - Scan for IAM misconfigurations'
    )
    parser.add_argument(
        '--profile',
        help='AWS profile name to use',
        default=None
    )
    parser.add_argument(
        '--region',
        help='AWS region',
        default='us-east-1'
    )
    parser.add_argument(
        '--json',
        help='Export results to JSON file',
        action='store_true'
    )
    parser.add_argument(
        '--output',
        help='JSON output filename',
        default='iam_audit_results.json'
    )
    
    args = parser.parse_args()
    
    try:
        # Run audit
        auditor = IAMSecurityAuditor(profile=args.profile, region=args.region)
        auditor.run_all_checks()
        auditor.print_results()
        
        # Export if requested
        if args.json:
            auditor.export_json(args.output)
        
    except Exception as e:
        print(f"\n❌ Audit failed: {e}")
        return 1
    
    return 0


if __name__ == '__main__':
    exit(main())