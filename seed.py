"""Run with sandbox operator credentials and a Cognito user's actual sub."""
import argparse,boto3
p=argparse.ArgumentParser(); p.add_argument('--table',required=True); p.add_argument('--sub',required=True); a=p.parse_args()
t=boto3.resource('dynamodb').Table(a.table)
items=[{'pk':'USER#'+a.sub,'sk':'GRANT#PA-001','tenant':'demo-a','role':'reviewer','active':True}, {'pk':'CASE#PA-001','sk':'DATA','tenant':'demo-a','procedure':'synthetic procedure A','clinical_summary':'Synthetic notes only; supporting documentation incomplete.','claim_summary':'Synthetic claim history: no prior claim found.','policy_id':'POL-DEMO'}, {'pk':'CASE#PA-002','sk':'DATA','tenant':'demo-b','procedure':'synthetic procedure B','clinical_summary':'Synthetic other tenant notes.','policy_id':'POL-DEMO'}, {'pk':'TENANT#demo-a','sk':'POLICY#POL-DEMO','tenant':'demo-a','id':'POL-DEMO','active':True,'version':'v1','criteria':'Training-only policy: request missing evidence for reviewer.'}]
for item in items: t.put_item(Item=item,ConditionExpression='attribute_not_exists(pk)')
print('Seeded synthetic items; PA-001 assigned, PA-002 unassigned.')
