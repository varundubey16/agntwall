#agntwall, stdlib only. same args as agntwall.py
import os,sys
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','common'))
import agntwall
sys.exit(agntwall.main(sys.argv))
#sys.





