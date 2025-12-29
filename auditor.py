import boto3
from botocore.exceptions import NoCredentialsError, ClientError

def check_security_group(ec2_client, sg_id):
    """
    Ive made the following function to analyse a specific Security Group to see if port 22 (SSH) is open to everyone.
    Returns True if it is vulnerable, False if it is secure.
    """
    try:
        # To get the specific rules for this security group
        response = ec2_client.describe_security_groups(GroupIds=[sg_id])
        security_group = response['SecurityGroups'][0]
        
        # for loop since it can have many permissions. We need to check them all.
        for permission in security_group['IpPermissions']:
            #This filters it since we are only interested in rules that allow traffic from specific IP ranges
            if 'IpRanges' in permission:
                for range in permission['IpRanges']:
                    # "0.0.0.0/0" means "The entire internet". This is a huge red flag for SSH.
                    if range['CidrIp'] == '0.0.0.0/0':
                        
                        # Here I check which ports are actually allowed 
                        from_port = permission.get('FromPort')
                        to_port = permission.get('ToPort')
                        protocol = permission.get('IpProtocol')
                        
                        # Protocol '-1' allows ALL traffic. 
                        # Or, if the range includes port 22 (e.g., port 20-30), it's vulnerable.
                        if protocol == '-1' or (from_port <= 22 and to_port >= 22):
                            return True
    except ClientError:
        # If we can't read the SG for some reason, we then assume it's not our fault and move on.
        return False
    
    # If we get through all rules without finding a vulnerability, it's safe.
    return False

def audit_ec2(ec2_client):
    print("\n--- Scanning EC2 Instances (Compute) ---")
    # Gathering a list of all servers in this region
    response = ec2_client.describe_instances()
    
    # AWS wraps instances in "Reservations", so we have to dig two levels deep
    for reservation in response['Reservations']:
        for instance in reservation['Instances']:
            instance_id = instance['InstanceId']
            
            # Check every Security Group attached to this server
            # Then we check all the firewalls since a server can have many   
            for sg in instance['SecurityGroups']:
                if check_security_group(ec2_client, sg['GroupId']):
                    print(f"  [CRITICAL] Instance {instance_id} has Open SSH (Port 22) to the internet!")
                else:
                    print(f"  [OK] Instance {instance_id} is secure.")

def audit_s3(s3_client):
    print("\n--- Scanning S3 Buckets (Storage) ---")
    try:
        # Listing of all bucket names
        response = s3_client.list_buckets()
        
        for bucket in response['Buckets']:
            name = bucket['Name']
            try:
                # We specifically check the "Block Public Access" settings
                # This was the default setting which i unchecked on purpose to demonstate the audit
                pab = s3_client.get_public_access_block(Bucket=name)
                conf = pab['PublicAccessBlockConfiguration']
                
                # We want ALL four block settings to be True for maximum security
                if conf['BlockPublicAcls'] and conf['BlockPublicPolicy'] and conf['IgnorePublicAcls'] and conf['RestrictPublicBuckets']:
                    print(f"  [OK] Bucket '{name}' is private and secure.")
                else:
                    print(f"  [WARNING] Bucket '{name}' has weak public access settings.")
                    
            except ClientError as e:
                # If the configuration doesn't exist, it throws a specific error code.
                # meaning the user never turned on Block Public Access (Risk).
                if e.response['Error']['Code'] == 'NoSuchPublicAccessBlockConfiguration':
                    print(f"  [WARNING] Bucket '{name}' is missing Public Access Block configuration!")
                else:
                    print(f"  [ERROR] Could not check bucket '{name}': {e}")
                    
    except ClientError as e:
        print(f"Error listing buckets: {e}")

def main():
    try:
        # Initialize the Boto3 clients for the services we want to scan
        # Note: We hardcode us-east-1 here, but we can change to be dynamic in another version of this script
        ec2 = boto3.client('ec2', region_name='us-east-1')
        s3 = boto3.client('s3')
        
        audit_ec2(ec2)
        audit_s3(s3)
        
        print("\n--- Audit Complete ---")
        
    except NoCredentialsError:
        print("Error: Could not find AWS credentials. Please run 'aws configure'.")

if __name__ == "__main__":
    main()